//! OCI layer extraction into a temporary root: whatever the archive holds
//! (`..` paths, absolute paths, symlinks and hard links pointing out,
//! whiteouts, entries replacing each other), nothing outside the root is
//! created, changed or removed.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use qontain_oci::{Compression, ExtractOptions, Extractor};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Arbitrary, Debug)]
enum Kind {
    File,
    Dir,
    Symlink,
    HardLink,
    Fifo,
}

#[derive(Arbitrary, Debug)]
struct Entry {
    kind: Kind,
    /// Path components, joined with '/'; a leading empty one makes the
    /// path absolute.
    path: Vec<Name>,
    link: Vec<Name>,
    mode: u16,
    data: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
enum Name {
    Up,
    Here,
    Empty,
    Whiteout,
    Opaque,
    /// The absolute directory that must stay untouched.
    Outside,
    Plain(u8),
    Raw(String),
}

impl Name {
    fn as_str(&self) -> String {
        match self {
            Name::Up => "..".into(),
            Name::Here => ".".into(),
            Name::Empty => String::new(),
            Name::Whiteout => ".wh.a".into(),
            Name::Opaque => ".wh..wh..opq".into(),
            Name::Outside => outside().to_string_lossy().trim_start_matches('/').into(),
            Name::Plain(n) => {
                ["a", "b", "etc", "usr", "bin", "var", "run", "tmp"][*n as usize % 8].into()
            }
            Name::Raw(s) => s.clone(),
        }
    }
}

fn join(names: &[Name]) -> Vec<u8> {
    names
        .iter()
        .map(Name::as_str)
        .collect::<Vec<_>>()
        .join("/")
        .into_bytes()
}

#[derive(Arbitrary, Debug)]
enum Input {
    Entries {
        entries: Vec<Entry>,
        app: bool,
    },
    /// Raw bytes as a whole (optionally compressed) layer.
    Raw {
        bytes: Vec<u8>,
        gzip: bool,
    },
}

/// A fixed absolute directory with a sentinel, so archives can aim
/// absolute paths and symlinks at it.
fn outside() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join("qontain-fuzz-oci-outside");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sentinel"), b"untouched").unwrap();
        dir
    })
}

fn tar_of(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries.iter().take(64) {
        let mut header = tar::Header::new_gnu();
        let path = join(&entry.path);
        let link = join(&entry.link);
        let name = &mut header.as_old_mut().name;
        let n = path.len().min(name.len());
        name[..n].copy_from_slice(&path[..n]);
        let linkname = &mut header.as_old_mut().linkname;
        let n = link.len().min(linkname.len());
        linkname[..n].copy_from_slice(&link[..n]);
        header.set_entry_type(match entry.kind {
            Kind::File => tar::EntryType::Regular,
            Kind::Dir => tar::EntryType::Directory,
            Kind::Symlink => tar::EntryType::Symlink,
            Kind::HardLink => tar::EntryType::Link,
            Kind::Fifo => tar::EntryType::Fifo,
        });
        header.set_mode(u32::from(entry.mode));
        let data: &[u8] = match entry.kind {
            Kind::File => &entry.data[..entry.data.len().min(4096)],
            _ => &[],
        };
        header.set_size(data.len() as u64);
        header.set_cksum();
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

/// Every path under `dir`, with its type, content or link target, without
/// following symlinks; `skip` (the root) is left out.
fn snapshot(dir: &Path, skip: Option<&Path>) -> BTreeMap<PathBuf, String> {
    let mut seen = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if Some(path.as_path()) == skip {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let what = if meta.file_type().is_symlink() {
                format!("link {:?}", std::fs::read_link(&path).unwrap())
            } else if meta.is_dir() {
                stack.push(path.clone());
                "dir".to_string()
            } else {
                format!("file {:?}", std::fs::read(&path).unwrap_or_default())
            };
            seen.insert(path, what);
        }
    }
    seen
}

fuzz_target!(|input: Input| {
    let base = tempfile::tempdir().unwrap();
    let root = base.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(base.path().join("outside")).unwrap();
    std::fs::write(base.path().join("outside/sentinel"), b"untouched").unwrap();
    let outside_before = snapshot(outside(), None);
    let base_before = snapshot(base.path(), Some(&root));

    let limits = |options: ExtractOptions| ExtractOptions {
        max_bytes: 1 << 20,
        max_entries: 256,
        ..options
    };
    match &input {
        Input::Entries { entries, app } => {
            let options = if *app {
                ExtractOptions::app()
            } else {
                ExtractOptions::image()
            };
            if let Ok(mut extractor) = Extractor::new(&root, limits(options)) {
                let layer = tar_of(entries);
                let _ = extractor.apply_layer(layer.as_slice(), Compression::None);
                // A second layer over the first, as images stack them.
                let _ = extractor.apply_layer(layer.as_slice(), Compression::None);
            }
        }
        Input::Raw { bytes, gzip } => {
            if let Ok(mut extractor) = Extractor::new(&root, limits(ExtractOptions::image())) {
                let compression = if *gzip {
                    Compression::Gzip
                } else {
                    Compression::None
                };
                let _ = extractor.apply_layer(bytes.as_slice(), compression);
            }
        }
    }

    assert_eq!(
        snapshot(base.path(), Some(&root)),
        base_before,
        "extraction changed something next to the root"
    );
    assert_eq!(
        snapshot(outside(), None),
        outside_before,
        "extraction changed an absolute path outside the root"
    );
    assert!(
        root.is_dir()
            && !std::fs::symlink_metadata(&root)
                .unwrap()
                .file_type()
                .is_symlink()
    );
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let _ = std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755));
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(entry.path());
            }
        }
    }
});
