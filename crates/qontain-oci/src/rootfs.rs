use anyhow::Result;
use flate2::read::GzDecoder;
use std::fs;
use std::path::{Component, Path, PathBuf};
use tar::Archive;

/// Extract an OCI layer (gzipped tar) into `target_dir`, with full path
/// traversal protection.
///
/// # Security
///
/// Every path in the tar archive is validated before extraction:
///  - Absolute paths are rejected.
///  - Paths containing `..` components are rejected.
///  - Paths that resolve outside `target_dir` (via symlink or otherwise)
///    are rejected.
///  - Symlink targets are validated to not point outside `target_dir`.
///
/// This prevents a malicious OCI layer from writing files outside the
/// intended rootfs directory (e.g. overwriting `/etc/shadow` on the host).
pub fn extract_rootfs(layer_data: &[u8], target_dir: &Path) -> Result<()> {
    fs::create_dir_all(target_dir)?;
    let target_dir = target_dir.canonicalize()?;

    let decoder = GzDecoder::new(layer_data);
    let mut archive = Archive::new(decoder);
    archive.set_preserve_permissions(true);
    archive.set_preserve_mtime(true);

    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path()?.into_owned();

        // --- Path traversal validation ---
        validate_tar_path(&raw_path)?;

        let file_name = raw_path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        // Handle whiteout files (OCI layer deletion markers)
        if let Some(deleted_name) = file_name.strip_prefix(".wh.") {
            // ".wh..wh..opq" is the opaque whiteout -- handled separately below
            if deleted_name == ".wh..opq" {
                // Opaque whiteout: delete all children of the parent directory
                if let Some(parent) = raw_path.parent() {
                    let opaque_dir = target_dir.join(parent);
                    if opaque_dir.exists() {
                        for child in fs::read_dir(&opaque_dir)? {
                            let child = child?;
                            let child_path = child.path();
                            if child_path.is_dir() {
                                let _ = fs::remove_dir_all(&child_path);
                            } else {
                                let _ = fs::remove_file(&child_path);
                            }
                        }
                    }
                }
                continue;
            }

            // Regular whiteout: delete the named entry
            let deleted_path = if let Some(parent) = raw_path.parent() {
                target_dir.join(parent).join(deleted_name)
            } else {
                target_dir.join(deleted_name)
            };

            if deleted_path.is_dir() {
                let _ = fs::remove_dir_all(&deleted_path);
            } else {
                let _ = fs::remove_file(&deleted_path);
            }
            continue;
        }

        // Skip opaque whiteout marker (also matched by the .wh. prefix check,
        // but be explicit)
        if file_name == ".wh..wh..opq" {
            continue;
        }

        let full_path = target_dir.join(&raw_path);

        // Validate that the resolved path is still inside target_dir.
        // We check the parent directory (which must exist or be created)
        // because the file itself doesn't exist yet.
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent)?;
        }
        validate_resolved_path(&full_path, &target_dir)?;

        // A hard link names another archive member, relative to the archive
        // root. Entry::unpack would resolve it against the process's working
        // directory, so link it inside target_dir explicitly.
        if entry.header().entry_type().is_hard_link() {
            let link = entry
                .link_name()?
                .ok_or_else(|| anyhow::anyhow!("hard link {:?} has no target", raw_path))?
                .into_owned();
            validate_tar_path(&link)?;
            let source = target_dir.join(&link);
            validate_resolved_path(&source, &target_dir)?;
            if fs::symlink_metadata(&full_path).is_ok() {
                fs::remove_file(&full_path)?;
            }
            fs::hard_link(&source, &full_path).map_err(|e| {
                anyhow::anyhow!("Failed to hard link {:?} to {:?}: {}", raw_path, link, e)
            })?;
            continue;
        }

        // If the entry is a symlink, validate its target
        if let Some(link_target) = entry.link_name()? {
            validate_symlink_target(&full_path, link_target.as_ref(), &target_dir)?;
        }

        entry
            .unpack(&full_path)
            .map_err(|e| anyhow::anyhow!("Failed to extract {:?}: {}", raw_path, e))?;
    }

    tracing::info!(target = %target_dir.display(), "Layer extracted");
    Ok(())
}

/// Reject paths that contain `..` or are absolute.
fn validate_tar_path(path: &Path) -> Result<()> {
    // Reject absolute paths
    if path.is_absolute() {
        anyhow::bail!(
            "Refusing to extract absolute path from tar archive: {}",
            path.display()
        );
    }

    // Reject any component that is `..`
    for component in path.components() {
        match component {
            Component::ParentDir => {
                anyhow::bail!(
                    "Refusing to extract path with '..' from tar archive: {}",
                    path.display()
                );
            }
            Component::RootDir => {
                anyhow::bail!(
                    "Refusing to extract path with root component from tar archive: {}",
                    path.display()
                );
            }
            _ => {}
        }
    }

    Ok(())
}

/// After constructing the full path, verify that it (or its parent) resolves
/// to somewhere inside `target_dir`.  This catches symlink-based escapes.
fn validate_resolved_path(path: &Path, target_dir: &Path) -> Result<()> {
    // Try to canonicalize the path.  If the file doesn't exist yet,
    // canonicalize the parent instead.
    let resolved = if path.exists() {
        path.canonicalize()?
    } else if let Some(parent) = path.parent() {
        if parent.exists() {
            parent.canonicalize()?.join(
                path.file_name()
                    .ok_or_else(|| anyhow::anyhow!("Path has no filename: {}", path.display()))?,
            )
        } else {
            // Parent doesn't exist either; the path was just created by
            // create_dir_all above, so re-canonicalize
            parent.canonicalize()?.join(
                path.file_name()
                    .ok_or_else(|| anyhow::anyhow!("Path has no filename: {}", path.display()))?,
            )
        }
    } else {
        path.to_path_buf()
    };

    if !resolved.starts_with(target_dir) {
        anyhow::bail!(
            "Path traversal detected: {} resolves to {} which is outside {}",
            path.display(),
            resolved.display(),
            target_dir.display()
        );
    }

    Ok(())
}

/// Validate that a symlink target does not point outside the rootfs.
fn validate_symlink_target(link_path: &Path, target: &Path, root: &Path) -> Result<()> {
    // Resolve the symlink target relative to the link's parent directory
    let resolved = if target.is_absolute() {
        // Absolute symlink: resolve relative to the rootfs root
        root.join(target.strip_prefix("/").unwrap_or(target))
    } else {
        // Relative symlink: resolve relative to the link's parent
        let parent = link_path.parent().unwrap_or(root);
        parent.join(target)
    };

    // Normalize the path by resolving `.` and `..` components lexically
    let normalized = normalize_path(&resolved);

    if !normalized.starts_with(root) {
        anyhow::bail!(
            "Symlink escape detected: {:?} -> {:?} resolves to {:?} which is outside {:?}",
            link_path,
            target,
            normalized,
            root
        );
    }

    Ok(())
}

/// Lexically normalize a path by resolving `.` and `..` without touching the
/// filesystem (so it works on paths that don't exist yet).
fn normalize_path(path: &Path) -> PathBuf {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                // Pop the last component if possible (but never go above root)
                if !components.is_empty() {
                    components.pop();
                }
            }
            Component::CurDir => {
                // Skip `.`
            }
            other => {
                components.push(other);
            }
        }
    }
    components.iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn create_test_layer(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            for (path, content) in files {
                let mut header = tar::Header::new_gnu();
                header.set_path(path).unwrap();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append(&header, *content).unwrap();
            }
            builder.finish().unwrap();
        }
        encoder.finish().unwrap()
    }

    /// Build a tar.gz with arbitrary paths by writing the tar header bytes
    /// directly, bypassing the `tar` crate's own safety checks.  This lets
    /// us craft malicious archives for testing our extraction validator.
    fn create_malicious_layer(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            // We write raw 512-byte tar blocks.
            for (path, content) in files {
                let path_bytes = path.as_bytes();
                assert!(
                    path_bytes.len() < 100,
                    "path too long for simple tar header"
                );

                // 512-byte header block
                let mut header = [0u8; 512];
                // name field: bytes 0..100
                header[..path_bytes.len()].copy_from_slice(path_bytes);
                // mode: bytes 100..108  ("0000644\0")
                header[100..108].copy_from_slice(b"0000644\0");
                // uid: bytes 108..116
                header[108..116].copy_from_slice(b"0001000\0");
                // gid: bytes 116..124
                header[116..124].copy_from_slice(b"0001000\0");
                // size: bytes 124..136 (octal, 11 digits + null)
                let size_str = format!("{:011o}\0", content.len());
                header[124..136].copy_from_slice(size_str.as_bytes());
                // mtime: bytes 136..148
                header[136..148].copy_from_slice(b"00000000000\0");
                // typeflag: byte 156, '0' = regular file
                header[156] = b'0';
                // magic: bytes 257..263 "ustar\0"
                header[257..263].copy_from_slice(b"ustar\0");
                // version: bytes 263..265 "00"
                header[263..265].copy_from_slice(b"00");

                // Compute checksum (bytes 148..156 are treated as spaces)
                header[148..156].copy_from_slice(b"        ");
                let cksum: u32 = header.iter().map(|&b| b as u32).sum();
                let cksum_str = format!("{:06o}\0 ", cksum);
                header[148..156].copy_from_slice(cksum_str.as_bytes());

                encoder.write_all(&header).unwrap();

                // Data blocks (padded to 512 bytes)
                encoder.write_all(content).unwrap();
                let padding = (512 - (content.len() % 512)) % 512;
                if padding > 0 {
                    encoder.write_all(&vec![0u8; padding]).unwrap();
                }
            }
            // Two 512-byte zero blocks mark end of archive
            encoder.write_all(&[0u8; 1024]).unwrap();
        }
        encoder.finish().unwrap()
    }

    fn create_layer_with_symlink(files: &[(&str, &[u8])], links: &[(&str, &str)]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            for (path, content) in files {
                let mut header = tar::Header::new_gnu();
                header.set_path(path).unwrap();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append(&header, *content).unwrap();
            }
            for (link_path, target) in links {
                let mut header = tar::Header::new_gnu();
                header.set_path(link_path).unwrap();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                header.set_cksum();
                builder.append_link(&mut header, link_path, target).unwrap();
            }
            builder.finish().unwrap();
        }
        encoder.finish().unwrap()
    }

    fn layer_with_hard_link(link: &str, target: &str) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut encoder);
            let mut file = tar::Header::new_gnu();
            file.set_path("usr/bin/perl5.40.1").unwrap();
            file.set_size(4);
            file.set_mode(0o755);
            file.set_cksum();
            builder.append(&file, &b"perl"[..]).unwrap();
            let mut hard = tar::Header::new_gnu();
            hard.set_entry_type(tar::EntryType::Link);
            hard.set_size(0);
            hard.set_mode(0o755);
            builder.append_link(&mut hard, link, target).unwrap();
            builder.finish().unwrap();
        }
        encoder.finish().unwrap()
    }

    #[test]
    fn hard_links_resolve_inside_the_rootfs() {
        let dir = tempfile::tempdir().unwrap();
        extract_rootfs(
            &layer_with_hard_link("usr/bin/perl", "usr/bin/perl5.40.1"),
            dir.path(),
        )
        .unwrap();
        let linked = dir.path().join("usr/bin/perl");
        assert_eq!(fs::read(&linked).unwrap(), b"perl");
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(&linked).unwrap().ino(),
            fs::metadata(dir.path().join("usr/bin/perl5.40.1"))
                .unwrap()
                .ino()
        );
    }

    #[test]
    fn reject_hard_link_escape() {
        let dir = tempfile::tempdir().unwrap();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            // Raw header: tar::Builder refuses '..' in link names itself.
            let mut header = [0u8; 512];
            header[..4].copy_from_slice(b"evil");
            header[100..108].copy_from_slice(b"0000644\0");
            header[124..136].copy_from_slice(b"00000000000\0");
            header[136..148].copy_from_slice(b"00000000000\0");
            header[156] = b'1';
            let target = b"../../etc/shadow";
            header[157..157 + target.len()].copy_from_slice(target);
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            header[148..156].copy_from_slice(b"        ");
            let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
            header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            encoder.write_all(&header).unwrap();
            encoder.write_all(&[0u8; 1024]).unwrap();
        }
        let err = extract_rootfs(&encoder.finish().unwrap(), dir.path()).unwrap_err();
        assert!(err.to_string().contains(".."), "{err}");
    }

    #[test]
    fn extract_simple_layer() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_test_layer(&[
            ("hello.txt", b"Hello, world!"),
            ("dir/nested.txt", b"nested content"),
        ]);

        extract_rootfs(&layer, dir.path()).unwrap();

        assert_eq!(
            fs::read_to_string(dir.path().join("hello.txt")).unwrap(),
            "Hello, world!"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("dir/nested.txt")).unwrap(),
            "nested content"
        );
    }

    #[test]
    fn extract_empty_layer() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_test_layer(&[]);
        extract_rootfs(&layer, dir.path()).unwrap();
        assert!(dir.path().exists());
    }

    #[test]
    fn extract_overwrites_existing() {
        let dir = tempfile::tempdir().unwrap();

        let layer1 = create_test_layer(&[("file.txt", b"version 1")]);
        extract_rootfs(&layer1, dir.path()).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("file.txt")).unwrap(),
            "version 1"
        );

        let layer2 = create_test_layer(&[("file.txt", b"version 2")]);
        extract_rootfs(&layer2, dir.path()).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("file.txt")).unwrap(),
            "version 2"
        );
    }

    #[test]
    fn reject_path_traversal_dotdot() {
        let dir = tempfile::tempdir().unwrap();
        // Use raw tar creation to bypass the tar crate's own path checks
        let layer = create_malicious_layer(&[("../etc/shadow", b"pwned")]);

        let result = extract_rootfs(&layer, dir.path());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains(".."), "Error should mention '..': {}", err);
    }

    #[test]
    fn reject_absolute_path() {
        let dir = tempfile::tempdir().unwrap();
        // Use raw tar creation to bypass the tar crate's own path checks
        let layer = create_malicious_layer(&[("/etc/shadow", b"pwned")]);

        let result = extract_rootfs(&layer, dir.path());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("absolute"),
            "Error should mention 'absolute': {}",
            err
        );
    }

    #[test]
    fn reject_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_layer_with_symlink(&[], &[("escape", "../../etc/shadow")]);

        let result = extract_rootfs(&layer, dir.path());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("escape") || err.contains("outside"),
            "Error should mention escape: {}",
            err
        );
    }

    #[test]
    fn allow_safe_relative_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let layer = create_layer_with_symlink(
            &[("lib/libfoo.so.1.0", b"library")],
            &[("lib/libfoo.so", "libfoo.so.1.0")],
        );

        // Should succeed -- the symlink stays inside the rootfs
        extract_rootfs(&layer, dir.path()).unwrap();
    }
}
