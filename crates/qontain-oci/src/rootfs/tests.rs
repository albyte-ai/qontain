use super::*;
use crate::error::OciError;
use flate2::write::GzEncoder;
use rstest::rstest;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

enum E<'a> {
    File(&'a str, &'a [u8], u32),
    Dir(&'a str, u32),
    Symlink(&'a str, &'a str),
    Hardlink(&'a str, &'a str),
    Device(&'a str),
    /// Any type flag with a body, e.g. `L` (GNU long name), `x` (PAX).
    Raw(&'a str, u8, &'a [u8]),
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
            E::Raw(p, kind, d) => (p, kind, "", d, 0o644),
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

/// Whether this process can write anywhere regardless of permissions, which
/// makes permission-denied cases unreachable.
fn is_root() -> bool {
    let dir = tempfile::tempdir().unwrap();
    fs::metadata(dir.path()).unwrap().uid() == 0
}

fn message(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

#[rstest]
#[case::oci_tar("application/vnd.oci.image.layer.v1.tar", Compression::None)]
#[case::docker_tar("application/vnd.docker.image.rootfs.diff.tar", Compression::None)]
#[case::oci_gzip("application/vnd.oci.image.layer.v1.tar+gzip", Compression::Gzip)]
#[case::docker_gzip("application/vnd.docker.image.rootfs.diff.tar.gzip", Compression::Gzip)]
#[case::oci_zstd("application/vnd.oci.image.layer.v1.tar+zstd", Compression::Zstd)]
fn layer_media_types_name_their_compression(
    #[case] media_type: &str,
    #[case] expected: Compression,
) {
    assert_eq!(Compression::from_media_type(media_type).unwrap(), expected);
}

#[test]
fn other_layer_media_types_are_invalid() {
    let err =
        Compression::from_media_type("application/vnd.oci.image.layer.v1.tar+bzip2").unwrap_err();
    assert!(matches!(OciError::find(&err), Some(OciError::Invalid(_))));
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
fn extract_rootfs_creates_the_target_and_applies_one_gzipped_layer() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("new/rootfs");
    extract_rootfs(
        &gz(&tar(&[E::File("etc/os-release", b"x", 0o644)]))[..],
        &target,
    )
    .unwrap();
    assert_eq!(fs::read(target.join("etc/os-release")).unwrap(), b"x");
}

#[test]
fn extract_rootfs_reports_a_target_it_cannot_create() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("file"), b"").unwrap();
    let target = dir.path().join("file/rootfs");
    let err = extract_rootfs(&gz(&tar(&[]))[..], &target).unwrap_err();
    assert!(message(&err).contains("cannot create"), "{err:#}");
}

#[test]
fn a_directory_entry_over_an_existing_directory_keeps_its_contents() {
    let w = World::new();
    w.apply(&[E::File("d/kept", b"k", 0o644)]).unwrap();
    w.apply(&[E::Dir("d", 0o750)]).unwrap();
    assert_eq!(fs::read(w.root.join("d/kept")).unwrap(), b"k");
    assert_eq!(
        fs::metadata(w.root.join("d")).unwrap().mode() & 0o7777,
        0o750
    );
}

#[test]
fn a_directory_replaced_later_in_its_layer_keeps_the_replacement() {
    let w = World::new();
    w.apply(&[E::Dir("target", 0o755)]).unwrap();
    w.apply(&[
        E::Dir("becomes_file", 0o500),
        E::File("becomes_file", b"f", 0o644),
        E::Dir("becomes_link", 0o500),
        E::Symlink("becomes_link", "/target"),
    ])
    .unwrap();
    w.apply(&[E::Dir("gone/sub", 0o500), E::Symlink("gone", "/nowhere")])
        .unwrap();
    assert_eq!(fs::read(w.root.join("becomes_file")).unwrap(), b"f");
    assert_eq!(
        fs::metadata(w.root.join("target")).unwrap().mode() & 0o7777,
        0o755,
        "the directory's mode went through the symlink that replaced it"
    );
}

#[rstest]
#[case::parent_dotdot(E::File("../host/x", b"pwned", 0o644), "..")]
#[case::absolute(E::File("/etc/shadow", b"pwned", 0o644), "absolute")]
#[case::hard_link_dotdot(E::Hardlink("evil", "../../etc/shadow"), "..")]
#[case::hard_link_absolute(E::Hardlink("evil", "/etc/shadow"), "absolute")]
fn paths_that_leave_the_root_are_refused(#[case] entry: E<'static>, #[case] reason: &str) {
    let w = World::new();
    let err = w.apply(&[entry]).unwrap_err();
    assert!(message(&err).contains(reason), "{err:#}");
    w.assert_host_untouched();
}

#[rstest]
#[case::missing_parent(E::Hardlink("h", "missing/x"), "hard link target missing/x missing")]
#[case::missing_file(E::Hardlink("h", "nothing"), "hard link to nothing")]
#[case::directory(E::Hardlink("h", "dir"), "hard link to a directory")]
#[case::the_root(E::Hardlink("h", "./"), "hard link to the root")]
fn hard_links_need_an_existing_non_directory_target(
    #[case] entry: E<'static>,
    #[case] reason: &str,
) {
    let w = World::new();
    w.apply(&[E::Dir("dir", 0o755)]).unwrap();
    let err = w.apply(&[entry]).unwrap_err();
    assert!(message(&err).contains(reason), "{err:#}");
    assert!(!w.has("h"));
}

/// `{host}` stands for the host directory next to the root.
#[rstest]
#[case::root("/", "")]
#[case::absolute_host_path("{host}", "{host}")]
#[case::dotdot("../host", "host")]
#[case::dotdot_past_the_root("a/../../../host", "host")]
fn writes_through_escaping_parent_symlinks_land_inside_the_root(
    #[case] target: &str,
    #[case] landed: &str,
) {
    let w = World::new();
    let host = w.host_str();
    let target = target.replace("{host}", &host);
    let landed = landed.replace("{host}", host.trim_start_matches('/'));
    w.apply(&[E::Symlink("h", &target), E::File("h/x/y", b"inside", 0o644)])
        .unwrap();
    w.apply(&[E::Dir("h/etc/sub", 0o755)]).unwrap();
    let base = w.root.join(&landed);
    assert_eq!(fs::read(base.join("x/y")).unwrap(), b"inside");
    assert!(base.join("etc/sub").is_dir());
    assert!(fs::symlink_metadata(w.root.join("h")).unwrap().is_symlink());
    w.assert_host_untouched();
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

#[rstest]
#[case::two_links("a/x")]
#[case::self_link("self/x")]
fn symlink_loops_are_an_error(#[case] path: &str) {
    let w = World::new();
    w.apply(&[
        E::Symlink("a", "b"),
        E::Symlink("b", "/a"),
        E::Symlink("self", "self"),
    ])
    .unwrap();
    let err = w.apply(&[E::File(path, b"", 0o644)]).unwrap_err();
    assert!(
        message(&err).contains("too many levels of symlinks"),
        "{err:#}"
    );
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
fn a_file_used_as_a_parent_directory_is_an_error() {
    let w = World::new();
    let err = w
        .apply(&[E::File("f", b"", 0o644), E::File("f/x", b"", 0o644)])
        .unwrap_err();
    assert!(message(&err).contains("is not a directory"), "{err:#}");
}

#[test]
fn a_name_longer_than_the_filesystem_allows_is_an_error() {
    let w = World::new();
    let mut name = "n".repeat(300).into_bytes();
    name.push(0);
    let err = w
        .apply(&[
            E::Raw("././@LongLink", b'L', &name),
            E::File("ignored", b"", 0o644),
        ])
        .unwrap_err();
    assert!(message(&err).contains("name too long"), "{err:#}");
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
        E::File("e/.wh.never-existed", b"", 0o644),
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
fn whiteout_markers_other_than_opaque_are_ignored() {
    let w = World::new();
    w.apply(&[E::File("keep", b"", 0o644)]).unwrap();
    w.apply(&[E::File(".wh..wh.plnk", b"", 0o644)]).unwrap();
    assert!(w.has("keep"));
    assert!(!w.has(".wh..wh.plnk"));
}

/// `{mirror}` is the host path re-rooted inside the root; `{root}` the root.
#[rstest]
#[case::through_absolute_link("h/.wh.etc", "{mirror}/etc")]
#[case::below_absolute_link("h/etc/.wh.passwd", "{mirror}/etc/passwd")]
#[case::opaque_through_absolute_link("h/.wh..wh..opq", "{mirror}/etc")]
#[case::through_relative_link("r/.wh.etc", "{root}/host/etc")]
fn whiteouts_through_escaping_symlinks_only_touch_the_root(
    #[case] whiteout: &str,
    #[case] gone: &str,
) {
    let w = World::new();
    let mirror = w.root.join(w.host_str().trim_start_matches('/'));
    fs::create_dir_all(mirror.join("etc")).unwrap();
    fs::write(mirror.join("etc/passwd"), b"in root").unwrap();
    fs::create_dir_all(w.root.join("host/etc")).unwrap();
    w.apply(&[E::Symlink("h", &w.host_str()), E::Symlink("r", "../host")])
        .unwrap();
    w.apply(&[E::File(whiteout, b"", 0o644)]).unwrap();
    let gone = gone
        .replace("{mirror}", mirror.to_str().unwrap())
        .replace("{root}", w.root.to_str().unwrap());
    assert!(fs::symlink_metadata(&gone).is_err(), "{gone} survived");
    w.assert_host_untouched();
}

#[rstest]
#[case::dotdot_in_dir("dir/.wh...")]
#[case::dot_in_dir("dir/.wh..")]
#[case::empty_in_dir("dir/.wh.")]
#[case::dotdot_at_root(".wh...")]
fn whiteout_names_that_are_not_names_are_rejected(#[case] whiteout: &str) {
    let w = World::new();
    w.apply(&[E::File("dir/keep", b"", 0o644), E::File("top", b"", 0o644)])
        .unwrap();
    let err = w.apply(&[E::File(whiteout, b"", 0o644)]).unwrap_err();
    assert!(message(&err).contains("invalid whiteout"), "{err:#}");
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
fn entries_in_a_directory_the_extractor_cannot_write_are_errors() {
    if is_root() {
        return;
    }
    let w = World::new();
    w.apply(&[E::File("ro/old", b"", 0o644), E::Dir("ro", 0o555)])
        .unwrap();
    let create = w.apply(&[E::File("ro/sub/x", b"", 0o644)]).unwrap_err();
    let replace = w.apply(&[E::File("ro/old", b"", 0o644)]).unwrap_err();
    fs::set_permissions(w.root.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
    w.apply(&[E::Dir("locked", 0o000)]).unwrap();
    let reopen = w.apply(&[E::Dir("locked", 0o755)]).unwrap_err();
    fs::set_permissions(w.root.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
    for err in [create, replace, reopen] {
        assert!(message(&err).contains("Permission denied"), "{err:#}");
    }
}

#[test]
fn a_file_larger_than_the_byte_limit_is_refused() {
    let w = World::new();
    let options = ExtractOptions {
        max_bytes: 1 << 20,
        ..ExtractOptions::image()
    };
    let zeros = vec![0u8; 4 << 20];
    let err = w
        .apply_with(&[E::File("bomb", &zeros, 0o644)], options)
        .unwrap_err();
    assert!(message(&err).contains("expands to more than"), "{err:#}");
    assert!(!w.has("bomb"));
}

#[test]
fn the_byte_limit_spans_layers() {
    let w = World::new();
    let options = ExtractOptions {
        max_bytes: 1 << 20,
        ..ExtractOptions::image()
    };
    let mut extractor = Extractor::new(&w.root, options).unwrap();
    let layer = gz(&tar(&[E::File("one", &vec![0u8; 600 << 10], 0o644)]));
    extractor
        .apply_layer(&layer[..], Compression::Gzip)
        .unwrap();
    let err = extractor
        .apply_layer(&layer[..], Compression::Gzip)
        .unwrap_err();
    assert!(message(&err).contains("expands to more than"), "{err:#}");
}

#[test]
fn the_entry_limit_spans_the_layer() {
    let w = World::new();
    let options = ExtractOptions {
        max_entries: 3,
        ..ExtractOptions::image()
    };
    let names: Vec<String> = (0..5).map(|i| format!("f{i}")).collect();
    let entries: Vec<E> = names.iter().map(|n| E::File(n, b"", 0o644)).collect();
    let err = w.apply_with(&entries, options).unwrap_err();
    assert!(message(&err).contains("more than 3 entries"), "{err:#}");
    assert!(!w.has("f3"));
}

#[rstest]
#[case::gnu_long_name(b'L')]
#[case::gnu_long_link(b'K')]
#[case::pax_record(b'x')]
fn oversized_entry_metadata_is_refused_before_it_is_buffered(#[case] kind: u8) {
    let w = World::new();
    let metadata = vec![b'a'; (MAX_ENTRY_METADATA_BYTES + 1) as usize];
    let err = w
        .apply(&[
            E::Raw("././@LongLink", kind, &metadata),
            E::File("x", b"", 0o644),
        ])
        .unwrap_err();
    assert!(
        matches!(OciError::find(&err), Some(OciError::Invalid(_))),
        "{err:#}"
    );
    assert!(message(&err).contains("metadata"), "{err:#}");
    assert!(!w.has("x"));
}

#[test]
fn long_names_within_the_metadata_limit_are_extracted() {
    let w = World::new();
    let name = format!("{}/file", "d".repeat(200));
    let mut long_name = name.clone().into_bytes();
    long_name.push(0);
    w.apply(&[
        E::Raw("././@LongLink", b'L', &long_name),
        E::File("ignored", b"long", 0o644),
    ])
    .unwrap();
    assert_eq!(fs::read(w.root.join(&name)).unwrap(), b"long");
}

#[test]
fn data_of_skipped_entries_counts_against_the_byte_limit() {
    let w = World::new();
    let options = ExtractOptions {
        max_bytes: 1 << 20,
        ..ExtractOptions::image()
    };
    let data = vec![0u8; 2 << 20];
    let err = w
        .apply_with(&[E::Raw("fifo", b'6', &data)], options)
        .unwrap_err();
    assert!(message(&err).contains("expands to more than"), "{err:#}");
    assert!(!w.has("fifo"));
}

#[test]
fn uncompressed_layers_are_extracted() {
    let w = World::new();
    let raw = tar(&[E::File("plain", b"p", 0o644)]);
    Extractor::new(&w.root, ExtractOptions::image())
        .unwrap()
        .apply_layer(&raw[..], Compression::None)
        .unwrap();
    assert_eq!(fs::read(w.root.join("plain")).unwrap(), b"p");
}

fn zstd(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

/// A skippable frame (magic 0x184D2A50) holding `payload`.
fn skippable(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x50, 0x2a, 0x4d, 0x18];
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn zstd_layers_are_extracted() {
    let w = World::new();
    let mut layer = zstd(&tar(&[E::File("zstd", b"z", 0o644)]));
    layer.extend(skippable(b"trailing"));
    Extractor::new(&w.root, ExtractOptions::image())
        .unwrap()
        .apply_layer(&layer[..], Compression::Zstd)
        .unwrap();
    assert_eq!(fs::read(w.root.join("zstd")).unwrap(), b"z");
}

#[test]
fn zstd_streams_decode_every_frame_and_skip_skippable_ones() {
    let mut stream = skippable(b"ignored");
    stream.extend(zstd(b"first "));
    stream.extend(skippable(b""));
    stream.extend(zstd(&[b'x'; 300_000]));
    let mut decoded = Vec::new();
    ZstdFrames::new(&stream[..])
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(&decoded[..6], b"first ");
    assert_eq!(decoded.len(), 6 + 300_000);
    assert!(decoded[6..].iter().all(|&b| b == b'x'));
}

#[test]
fn zstd_reads_into_an_empty_buffer_consume_nothing() {
    let stream = zstd(b"data");
    let mut frames = ZstdFrames::new(&stream[..]);
    assert_eq!(frames.read(&mut []).unwrap(), 0);
    let mut decoded = Vec::new();
    frames.read_to_end(&mut decoded).unwrap();
    assert_eq!(decoded, b"data");
}

#[test]
fn corrupt_zstd_data_is_an_error() {
    let mut decoded = Vec::new();
    let err = ZstdFrames::new(&b"not a zstd frame"[..])
        .read_to_end(&mut decoded)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Other);
}

#[rstest]
#[case::whiteout(E::File(".wh.x", b"", 0o644), "whiteouts are not allowed")]
#[case::absolute_symlink(E::Symlink("abs", "/etc/passwd"), "leaves the root")]
#[case::climbing_symlink(E::Symlink("lib/up", "../../x"), "leaves the root")]
fn app_layers_refuse_whiteouts_and_symlinks_out(#[case] entry: E<'static>, #[case] reason: &str) {
    let w = World::new();
    let err = w.apply_with(&[entry], ExtractOptions::app()).unwrap_err();
    assert!(message(&err).contains(reason), "{err:#}");
    w.assert_host_untouched();
}

#[test]
fn app_layers_keep_symlinks_that_stay_inside() {
    let w = World::new();
    w.apply_with(
        &[E::Symlink("lib/ok", "../agent.py")],
        ExtractOptions::app(),
    )
    .unwrap();
    assert!(
        fs::symlink_metadata(w.root.join("lib/ok"))
            .unwrap()
            .is_symlink()
    );
}

#[rstest]
#[case::absolute_parent_symlink("h/x")]
#[case::climbing_parent_symlink("up/x")]
fn app_layers_do_not_resolve_parent_symlinks_that_leave_the_root(#[case] path: &str) {
    let image = World::new();
    image
        .apply(&[E::Symlink("h", "/"), E::Symlink("up", "../..")])
        .unwrap();
    let err = Extractor::new(&image.root, ExtractOptions::app())
        .unwrap()
        .apply_layer(
            &gz(&tar(&[E::File(path, b"", 0o644)]))[..],
            Compression::Gzip,
        )
        .unwrap_err();
    assert!(message(&err).contains("symlink"), "{err:#}");
    assert!(!image.has("x"));
}

#[rstest]
#[case::sibling("a/link", "./x", false)]
#[case::up_one_from_a_subdirectory("a/b/link", "../x", false)]
#[case::up_past_the_root("a/link", "../../x", true)]
#[case::parent_of_the_root("link", "..", true)]
#[case::absolute("link", "/etc", true)]
#[case::down_then_up("link", "a/../../x", true)]
#[case::down_and_back("link", "a/../x", false)]
fn symlinks_escape_when_their_target_leaves_the_root_lexically(
    #[case] link: &str,
    #[case] target: &str,
    #[case] escapes: bool,
) {
    assert_eq!(symlink_escapes(Path::new(link), Path::new(target)), escapes);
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
fn opening_a_missing_rootfs_names_it() {
    let w = World::new();
    let missing = w.root.join("missing");
    let err = Rootfs::open(&missing).err().unwrap();
    assert_eq!(
        message(&err).split(':').next().unwrap(),
        format!("cannot open {}", missing.display())
    );
}

#[rstest]
#[case::missing_parent("no/such/file", "no/such/file does not exist")]
#[case::missing_file("nothing", "cannot open nothing")]
#[case::the_root("/", "cannot open the root itself")]
fn open_beneath_reports_what_it_could_not_open(#[case] path: &str, #[case] reason: &str) {
    let w = World::new();
    let err = Rootfs::open(&w.root)
        .unwrap()
        .open_beneath(path)
        .unwrap_err();
    assert!(message(&err).contains(reason), "{err:#}");
}

#[test]
fn the_root_itself_cannot_be_replaced_by_a_file() {
    let w = World::new();
    let err = Rootfs::open(&w.root)
        .unwrap()
        .write_file_beneath("/", &mut &b""[..], 0o644)
        .unwrap_err();
    assert!(
        message(&err).contains("cannot replace the root itself"),
        "{err:#}"
    );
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

#[test]
fn a_layer_of_exactly_the_entry_limit_is_extracted() {
    let w = World::new();
    let options = ExtractOptions {
        max_entries: 3,
        ..ExtractOptions::image()
    };
    w.apply_with(
        &[
            E::File("a", b"", 0o644),
            E::File("b", b"", 0o644),
            E::File("c", b"", 0o644),
        ],
        options,
    )
    .unwrap();
    assert!(w.has("c"));
}

#[test]
fn files_that_exactly_fill_the_byte_limit_are_extracted() {
    let w = World::new();
    let options = ExtractOptions {
        max_bytes: 8,
        ..ExtractOptions::image()
    };
    w.apply_with(
        &[E::File("a", b"1234", 0o644), E::File("b", b"5678", 0o644)],
        options,
    )
    .unwrap();
    assert_eq!(fs::read(w.root.join("b")).unwrap(), b"5678");
}

#[test]
fn a_file_larger_than_the_metadata_window_is_extracted() {
    let w = World::new();
    let big = vec![b'x'; (MAX_ENTRY_METADATA_BYTES * 3) as usize];
    w.apply(&[E::File("big", &big, 0o644), E::File("after", b"a", 0o644)])
        .unwrap();
    assert_eq!(
        fs::metadata(w.root.join("big")).unwrap().len(),
        big.len() as u64
    );
    assert!(w.has("after"));
}

#[test]
fn a_rootfs_must_be_a_directory() {
    let w = World::new();
    let file = w.host.join("etc/passwd");
    let err = Rootfs::open(&file).err().unwrap();
    assert!(
        message(&err).starts_with(&format!("cannot open {}", file.display())),
        "{err:#}"
    );
}

#[test]
fn a_new_file_is_never_opened_over_an_existing_entry() {
    let w = World::new();
    let passwd = w.host.join("etc/passwd");
    std::os::unix::fs::symlink(&passwd, w.root.join("link")).unwrap();
    fs::write(w.root.join("file"), b"old").unwrap();
    let root = Rootfs::open(&w.root).unwrap();
    for name in ["link", "file"] {
        let err = create_file(root.fd.as_fd(), OsStr::new(name)).unwrap_err();
        assert!(message(&err).contains("File exists"), "{name}: {err:#}");
    }
    assert_eq!(fs::read(w.root.join("file")).unwrap(), b"old");
    w.assert_host_untouched();
}

#[rstest]
#[case::file("file", Errno::NOTDIR)]
#[case::symlink_to_a_directory("link", Errno::NOTDIR)]
fn only_a_real_directory_opens_as_one(#[case] name: &str, #[case] errno: Errno) {
    let w = World::new();
    fs::write(w.root.join("file"), b"").unwrap();
    fs::create_dir(w.root.join("dir")).unwrap();
    std::os::unix::fs::symlink("dir", w.root.join("link")).unwrap();
    let root = Rootfs::open(&w.root).unwrap();
    assert!(open_dir_nofollow(root.fd.as_fd(), OsStr::new("dir")).is_ok());
    assert_eq!(
        open_dir_nofollow(root.fd.as_fd(), OsStr::new(name)).err(),
        Some(errno)
    );
}

#[test]
fn a_directory_replaced_by_a_relative_symlink_leaves_the_link_target_alone() {
    let w = World::new();
    w.apply(&[E::Dir("target", 0o755)]).unwrap();
    w.apply(&[
        E::Dir("becomes_link", 0o500),
        E::Symlink("becomes_link", "target"),
        E::Dir("becomes_file", 0o500),
        E::File("becomes_file", b"f", 0o644),
    ])
    .unwrap();
    let mode = |p: &str| fs::symlink_metadata(w.root.join(p)).unwrap().mode() & 0o7777;
    assert_eq!(mode("target"), 0o755);
    assert_eq!(mode("becomes_file"), 0o644);
}

/// A chain of `links` symlinks ending at a directory: l0 -> l1 -> ... -> dir.
fn symlink_chain(links: usize) -> Vec<(String, String)> {
    (0..links)
        .map(|i| {
            let next = if i + 1 == links {
                "dir".to_string()
            } else {
                format!("l{}", i + 1)
            };
            (format!("l{i}"), next)
        })
        .collect()
}

#[rstest]
#[case::at_the_limit(MAX_SYMLINK_HOPS, true)]
#[case::past_the_limit(MAX_SYMLINK_HOPS + 1, false)]
fn paths_resolve_through_at_most_the_symlink_hop_limit(
    #[case] links: usize,
    #[case] resolves: bool,
) {
    let w = World::new();
    let chain = symlink_chain(links);
    let mut entries = vec![E::Dir("dir", 0o755)];
    entries.extend(chain.iter().map(|(link, target)| E::Symlink(link, target)));
    w.apply(&entries).unwrap();
    let result = w.apply(&[E::File("l0/x", b"x", 0o644)]);
    assert_eq!(result.is_ok(), resolves, "{result:?}");
    assert_eq!(w.has("dir/x"), resolves);
}
