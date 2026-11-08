use super::*;
use flate2::write::GzEncoder;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

enum E<'a> {
    File(&'a str, &'a [u8], u32),
    Dir(&'a str, u32),
    Symlink(&'a str, &'a str),
    Hardlink(&'a str, &'a str),
    Device(&'a str),
}

/// Raw ustar headers, so paths and links the tar crate would refuse can be
/// written.
fn tar(entries: &[E]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let (path, kind, link, data, mode) = match *entry {
            E::File(p, d, m) => (p, b'0', "", d, m),
            E::Dir(p, m) => (p, b'5', "", &b""[..], m),
            E::Symlink(p, l) => (p, b'2', l, &b""[..], 0o777),
            E::Hardlink(p, l) => (p, b'1', l, &b""[..], 0o644),
            E::Device(p) => (p, b'3', "", &b""[..], 0o666),
        };
        assert!(path.len() < 100 && link.len() < 100);
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[156] = kind;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// A rootfs next to a "host" directory holding a sentinel, so escapes are
/// visible without touching the real host.
struct World {
    _dir: tempfile::TempDir,
    root: PathBuf,
    host: PathBuf,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let host = dir.path().join("host");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(host.join("etc")).unwrap();
        fs::write(host.join("etc/passwd"), b"root:x:0:0").unwrap();
        Self {
            _dir: dir,
            root,
            host,
        }
    }

    fn host_str(&self) -> String {
        self.host.to_str().unwrap().to_string()
    }

    fn apply(&self, entries: &[E]) -> Result<()> {
        self.apply_with(entries, ExtractOptions::image())
    }

    fn apply_with(&self, entries: &[E], options: ExtractOptions) -> Result<()> {
        Extractor::new(&self.root, options)?.apply_layer(&gz(&tar(entries))[..], Compression::Gzip)
    }

    fn assert_host_untouched(&self) {
        let mut names = walk(&self.host);
        names.sort();
        assert_eq!(names, ["etc", "etc/passwd"], "host directory changed");
        assert_eq!(
            fs::read(self.host.join("etc/passwd")).unwrap(),
            b"root:x:0:0"
        );
    }

    fn has(&self, path: &str) -> bool {
        fs::symlink_metadata(self.root.join(path)).is_ok()
    }
}

fn walk(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            out.push(
                path.strip_prefix(dir)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            );
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                stack.push(path);
            }
        }
    }
    out
}

#[test]
fn extracts_files_directories_and_links() {
    let w = World::new();
    w.apply(&[
        E::Dir("./", 0o755),
        E::File("./hello.txt", b"hi", 0o644),
        E::File("usr/lib/libfoo.so.1", b"lib", 0o755),
        E::Symlink("usr/lib/libfoo.so", "libfoo.so.1"),
        E::Hardlink("usr/bin/perl", "usr/lib/libfoo.so.1"),
    ])
    .unwrap();
    assert_eq!(fs::read(w.root.join("hello.txt")).unwrap(), b"hi");
    assert_eq!(fs::read(w.root.join("usr/lib/libfoo.so")).unwrap(), b"lib");
    assert_eq!(
        fs::metadata(w.root.join("usr/bin/perl")).unwrap().ino(),
        fs::metadata(w.root.join("usr/lib/libfoo.so.1"))
            .unwrap()
            .ino()
    );
    w.apply(&[E::File("hello.txt", b"v2", 0o644)]).unwrap();
    assert_eq!(fs::read(w.root.join("hello.txt")).unwrap(), b"v2");
}

#[test]
fn rejects_dotdot_and_absolute_paths() {
    let w = World::new();
    let err = w
        .apply(&[E::File("../host/x", b"pwned", 0o644)])
        .unwrap_err();
    assert!(format!("{err:#}").contains(".."), "{err:#}");
    let err = w
        .apply(&[E::File("/etc/shadow", b"pwned", 0o644)])
        .unwrap_err();
    assert!(format!("{err:#}").contains("absolute"), "{err:#}");
    let err = w
        .apply(&[E::Hardlink("evil", "../../etc/shadow")])
        .unwrap_err();
    assert!(format!("{err:#}").contains(".."), "{err:#}");
    w.assert_host_untouched();
}

#[test]
fn writes_through_escaping_parent_symlinks_land_inside_the_root() {
    let host = World::new().host_str();
    let rerooted = host.trim_start_matches('/').to_string();
    for (target, landed) in [
        ("/", ""),
        (host.as_str(), rerooted.as_str()),
        ("../host", "host"),
        ("a/../../../host", "host"),
    ] {
        let w = World::new();
        let target = target.replace(&host, &w.host_str());
        let landed = landed.replace(&rerooted, w.host_str().trim_start_matches('/'));
        w.apply(&[E::Symlink("h", &target), E::File("h/x/y", b"inside", 0o644)])
            .unwrap();
        w.apply(&[E::Dir("h/etc/sub", 0o755)]).unwrap();
        let base = w.root.join(&landed);
        assert_eq!(fs::read(base.join("x/y")).unwrap(), b"inside", "{target}");
        assert!(base.join("etc/sub").is_dir(), "{target}");
        assert!(fs::symlink_metadata(w.root.join("h")).unwrap().is_symlink());
        w.assert_host_untouched();
    }
}

#[test]
fn usual_base_image_symlinks_resolve_inside_the_root() {
    let w = World::new();
    w.apply(&[
        E::Dir("run", 0o755),
        E::Symlink("var/run", "/run"),
        E::Symlink("var/lock", "/run/lock"),
        E::Dir("usr/bin", 0o755),
        E::Symlink("bin", "usr/bin"),
        E::Symlink("a", "../../../../etc"),
    ])
    .unwrap();
    w.apply(&[
        E::File("var/run/x", b"r", 0o644),
        E::File("var/lock/l", b"l", 0o644),
        E::File("bin/sh", b"sh", 0o755),
        E::File("a/passwd", b"root", 0o644),
    ])
    .unwrap();
    assert_eq!(fs::read(w.root.join("run/x")).unwrap(), b"r");
    assert_eq!(fs::read(w.root.join("run/lock/l")).unwrap(), b"l");
    assert_eq!(fs::read(w.root.join("usr/bin/sh")).unwrap(), b"sh");
    assert_eq!(fs::read(w.root.join("etc/passwd")).unwrap(), b"root");
    w.assert_host_untouched();
}

#[test]
fn symlink_loops_are_an_error() {
    let w = World::new();
    w.apply(&[
        E::Symlink("a", "b"),
        E::Symlink("b", "/a"),
        E::Symlink("self", "self"),
    ])
    .unwrap();
    for path in ["a/x", "self/x"] {
        let err = w.apply(&[E::File(path, b"", 0o644)]).unwrap_err();
        assert!(
            format!("{err:#}").contains("too many levels of symlinks"),
            "{err:#}"
        );
    }
}

#[test]
fn relative_parent_symlinks_inside_the_root_are_followed() {
    let w = World::new();
    w.apply(&[E::Dir("usr/lib", 0o755), E::Symlink("lib", "usr/lib")])
        .unwrap();
    w.apply(&[E::File("lib/libc.so", b"c", 0o644)]).unwrap();
    assert_eq!(fs::read(w.root.join("usr/lib/libc.so")).unwrap(), b"c");
    assert!(
        fs::symlink_metadata(w.root.join("lib"))
            .unwrap()
            .is_symlink()
    );
}

#[test]
fn the_final_component_is_replaced_not_followed() {
    let w = World::new();
    let passwd = format!("{}/etc/passwd", w.host_str());
    w.apply(&[
        E::Symlink("passwd", &passwd),
        E::Symlink("dir", &w.host_str()),
    ])
    .unwrap();
    w.apply(&[
        E::File("passwd", b"pwned", 0o644),
        E::Dir("dir", 0o755),
        E::Hardlink("dir/h", "passwd"),
    ])
    .unwrap();
    assert_eq!(fs::read(w.root.join("passwd")).unwrap(), b"pwned");
    assert!(fs::symlink_metadata(w.root.join("dir")).unwrap().is_dir());
    w.assert_host_untouched();
}

#[test]
fn whiteouts_delete_lower_entries() {
    let w = World::new();
    w.apply(&[
        E::File("a/1", b"", 0o644),
        E::File("a/2", b"", 0o644),
        E::File("a/sub/deep", b"", 0o644),
        E::File("b", b"", 0o644),
        E::File("d/x/y", b"", 0o644),
        E::Symlink("d/link", &w.host_str()),
        E::File("e/keep", b"", 0o644),
    ])
    .unwrap();
    w.apply(&[
        E::File(".wh.b", b"", 0o644),
        E::File(".wh.d", b"", 0o644),
        E::File("a/.wh..wh..opq", b"", 0o644),
        E::File("a/3", b"", 0o644),
        E::File("missing/.wh.x", b"", 0o644),
    ])
    .unwrap();
    assert!(!w.has("b"));
    assert!(!w.has("d"));
    assert!(w.has("a/3") && !w.has("a/1") && !w.has("a/2") && !w.has("a/sub"));
    assert!(w.has("e/keep"));
    assert!(!w.has("missing"), "a whiteout creates no directories");
    assert!(!w.has(".wh.b") && !w.has("a/.wh..wh..opq"));
    w.assert_host_untouched();
}

#[test]
fn whiteouts_only_hide_lower_layers() {
    let w = World::new();
    w.apply(&[
        E::File("a/lower", b"", 0o644),
        E::File("c", b"lower", 0o644),
    ])
    .unwrap();
    w.apply(&[
        E::File("a/sub/new", b"", 0o644),
        E::File("a/new", b"", 0o644),
        E::File("a/.wh..wh..opq", b"", 0o644),
        E::File("c", b"upper", 0o644),
        E::File(".wh.c", b"", 0o644),
    ])
    .unwrap();
    assert!(w.has("a/new") && w.has("a/sub/new") && !w.has("a/lower"));
    assert_eq!(fs::read(w.root.join("c")).unwrap(), b"upper");
}

#[test]
fn whiteouts_through_escaping_symlinks_only_touch_the_root() {
    let w = World::new();
    let mirror = w.root.join(w.host_str().trim_start_matches('/'));
    let lower = |w: &World| {
        fs::create_dir_all(mirror.join("etc")).unwrap();
        fs::write(mirror.join("etc/passwd"), b"in root").unwrap();
        fs::create_dir_all(w.root.join("host/etc")).unwrap();
    };
    w.apply(&[E::Symlink("h", &w.host_str()), E::Symlink("r", "../host")])
        .unwrap();
    for (whiteout, gone) in [
        ("h/.wh.etc", mirror.join("etc")),
        ("h/etc/.wh.passwd", mirror.join("etc/passwd")),
        ("h/.wh..wh..opq", mirror.join("etc")),
        ("r/.wh.etc", w.root.join("host/etc")),
    ] {
        lower(&w);
        w.apply(&[E::File(whiteout, b"", 0o644)]).unwrap();
        assert!(fs::symlink_metadata(&gone).is_err(), "{whiteout}");
        w.assert_host_untouched();
    }
}

#[test]
fn whiteout_names_that_are_not_names_are_rejected() {
    let w = World::new();
    w.apply(&[E::File("dir/keep", b"", 0o644), E::File("top", b"", 0o644)])
        .unwrap();
    for whiteout in ["dir/.wh...", "dir/.wh..", "dir/.wh.", ".wh..."] {
        let err = w.apply(&[E::File(whiteout, b"", 0o644)]).unwrap_err();
        assert!(
            format!("{err:#}").contains("invalid whiteout"),
            "{whiteout}: {err:#}"
        );
    }
    assert!(w.has("dir/keep") && w.has("top"));
}

#[test]
fn setuid_and_setgid_are_dropped() {
    let w = World::new();
    w.apply(&[
        E::File("bin/su", b"x", 0o4755),
        E::File("bin/wall", b"x", 0o2755),
        E::Dir("shared", 0o2775),
        E::Dir("tmp", 0o1777),
        E::Dir("ro", 0o555),
        E::File("ro/file", b"x", 0o444),
    ])
    .unwrap();
    let mode = |p: &str| fs::symlink_metadata(w.root.join(p)).unwrap().mode() & 0o7777;
    assert_eq!(mode("bin/su"), 0o755);
    assert_eq!(mode("bin/wall"), 0o755);
    assert_eq!(mode("shared"), 0o775);
    assert_eq!(mode("tmp"), 0o1777);
    assert_eq!(mode("ro"), 0o555);
    fs::set_permissions(w.root.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn decompression_bombs_and_entry_floods_are_capped() {
    let w = World::new();
    let zeros = vec![0u8; 4 << 20];
    let options = ExtractOptions {
        max_bytes: 1 << 20,
        ..ExtractOptions::image()
    };
    let err = w
        .apply_with(&[E::File("bomb", &zeros, 0o644)], options.clone())
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("expands to more than"),
        "{err:#}"
    );

    let mut extractor = Extractor::new(&w.root, options).unwrap();
    let half = vec![0u8; 600 << 10];
    let layer = gz(&tar(&[E::File("one", &half, 0o644)]));
    extractor
        .apply_layer(&layer[..], Compression::Gzip)
        .unwrap();
    assert!(
        extractor
            .apply_layer(&layer[..], Compression::Gzip)
            .is_err(),
        "the cap spans layers"
    );

    let options = ExtractOptions {
        max_entries: 3,
        ..ExtractOptions::image()
    };
    let names: Vec<String> = (0..5).map(|i| format!("f{i}")).collect();
    let entries: Vec<E> = names.iter().map(|n| E::File(n, b"", 0o644)).collect();
    let err = w.apply_with(&entries, options).unwrap_err();
    assert!(format!("{err:#}").contains("entries"), "{err:#}");
}

#[test]
fn uncompressed_and_zstd_layers() {
    let w = World::new();
    let raw = tar(&[E::File("plain", b"p", 0o644)]);
    Extractor::new(&w.root, ExtractOptions::image())
        .unwrap()
        .apply_layer(&raw[..], Compression::None)
        .unwrap();
    let mut frames = ruzstd::encoding::compress_to_vec(
        &tar(&[E::File("zstd", b"z", 0o644)])[..],
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    frames.extend_from_slice(&[0x50, 0x2a, 0x4d, 0x18, 2, 0, 0, 0, 9, 9]);
    Extractor::new(&w.root, ExtractOptions::image())
        .unwrap()
        .apply_layer(&frames[..], Compression::Zstd)
        .unwrap();
    assert!(w.has("plain") && w.has("zstd"));
    assert!(Compression::from_media_type("application/vnd.oci.image.layer.v1.tar+bzip2").is_err());
}

#[test]
fn app_layers_refuse_whiteouts_and_symlinks_out() {
    let w = World::new();
    let app = ExtractOptions::app;
    assert!(
        w.apply_with(&[E::File(".wh.x", b"", 0o644)], app())
            .is_err()
    );
    assert!(
        w.apply_with(&[E::Symlink("abs", "/etc/passwd")], app())
            .is_err()
    );
    assert!(
        w.apply_with(&[E::Symlink("lib/up", "../../x")], app())
            .is_err()
    );
    w.apply_with(&[E::Symlink("lib/ok", "../agent.py")], app())
        .unwrap();

    let image = World::new();
    image
        .apply(&[E::Symlink("h", "/"), E::Symlink("up", "../..")])
        .unwrap();
    for path in ["h/x", "up/x"] {
        let err = Extractor::new(&image.root, app())
            .unwrap()
            .apply_layer(
                &gz(&tar(&[E::File(path, b"", 0o644)]))[..],
                Compression::Gzip,
            )
            .unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{path}: {err:#}");
    }
    assert!(!image.has("x"));
    w.assert_host_untouched();
}

#[test]
fn host_writes_beneath_a_rootfs_never_follow_its_symlinks() {
    let w = World::new();
    let passwd = format!("{}/etc/passwd", w.host_str());
    w.apply(&[
        E::Symlink(".qontain/qontain-guest", &passwd),
        E::Symlink("escape", &w.host_str()),
    ])
    .unwrap();
    let root = Rootfs::open(&w.root).unwrap();
    root.write_file_beneath("/.qontain/qontain-guest", &mut &b"helper"[..], 0o4755)
        .unwrap();
    let helper = w.root.join(".qontain/qontain-guest");
    assert_eq!(fs::read(&helper).unwrap(), b"helper");
    assert_eq!(fs::metadata(&helper).unwrap().mode() & 0o7777, 0o755);
    root.write_file_beneath("escape/etc/passwd", &mut &b"x"[..], 0o644)
        .unwrap();
    let mirrored = w
        .root
        .join(w.host_str().trim_start_matches('/'))
        .join("etc/passwd");
    assert_eq!(fs::read(&mirrored).unwrap(), b"x");
    let mut text = String::new();
    root.open_beneath("escape/etc/passwd")
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "x");
    text.clear();
    root.open_beneath(".qontain/qontain-guest")
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "helper");
    assert!(
        root.open_beneath("escape").is_err(),
        "final symlink refused"
    );
    w.assert_host_untouched();
}

#[test]
fn a_helper_dir_symlinked_to_etc_gets_the_helper_inside_the_root() {
    let w = World::new();
    w.apply(&[E::Dir("etc", 0o755), E::Symlink(".qontain", "/etc")])
        .unwrap();
    Rootfs::open(&w.root)
        .unwrap()
        .write_file_beneath("/.qontain/qontain-guest", &mut &b"helper"[..], 0o755)
        .unwrap();
    assert_eq!(
        fs::read(w.root.join("etc/qontain-guest")).unwrap(),
        b"helper"
    );
    w.assert_host_untouched();
}

#[test]
fn device_nodes_are_skipped_without_creating_parents() {
    let w = World::new();
    w.apply(&[E::Device("dev/sub/kmem"), E::File("ok", b"", 0o644)])
        .unwrap();
    assert!(w.has("ok") && !w.has("dev"));
}

#[test]
fn mount_points_are_created_inside_the_root_through_absolute_symlinks() {
    let w = World::new();
    w.apply(&[E::Dir("srv", 0o755), E::Symlink("data", "/srv")])
        .unwrap();
    let root = Rootfs::open(&w.root).unwrap();
    root.create_dir_beneath("/probe").unwrap();
    root.create_dir_beneath("/data/a/b").unwrap();
    root.create_dir_beneath("/probe").unwrap();
    assert!(w.root.join("probe").is_dir());
    assert!(w.root.join("srv/a/b").is_dir());
    w.assert_host_untouched();
}
