use super::*;
use rstest::rstest;

#[rstest]
#[case::read_only(true)]
#[case::writable(false)]
fn volumes_are_nosuid_and_nodev_and_read_only_only_when_asked(#[case] read_only: bool) {
    let flags = mount_flags(read_only);
    assert_ne!(flags & libc::MS_NOSUID, 0);
    assert_ne!(flags & libc::MS_NODEV, 0);
    assert_eq!(flags & libc::MS_RDONLY != 0, read_only);
}

#[test]
fn a_volume_that_cannot_be_mounted_is_an_error_after_its_path_exists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data/volume");
    let volume = Volume {
        tag: "no-such-virtiofs-tag".into(),
        path: path.to_str().unwrap().into(),
        read_only: true,
    };
    assert!(mount(&volume).is_err());
    assert!(path.is_dir());
}

#[test]
fn a_tag_with_a_nul_byte_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let volume = Volume {
        tag: "bad\0tag".into(),
        path: dir.path().to_str().unwrap().into(),
        read_only: false,
    };
    assert_eq!(
        mount(&volume).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}
