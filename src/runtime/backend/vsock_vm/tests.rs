use super::*;

#[test]
fn the_sockets_dir_starts_empty_and_private_and_goes_with_the_agent() {
    use std::os::unix::fs::PermissionsExt;
    let run = tempfile::tempdir().unwrap();
    let path = vsock_plan::sockets_dir(run.path());
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("port-1.sock"), "stale").unwrap();
    let dir = SocketDir::create(&path).unwrap();
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    drop(dir);
    assert!(!path.exists());
}
