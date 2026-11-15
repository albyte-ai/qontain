use super::*;

#[test]
fn everything_lives_under_the_root() {
    let paths = RuntimePaths::new("/x/.qontain");
    assert_eq!(paths.root(), Path::new("/x/.qontain"));
    assert_eq!(paths.state_file(), Path::new("/x/.qontain/state.json"));
    assert_eq!(paths.images(), Path::new("/x/.qontain/images"));
    assert_eq!(paths.run_root(), Path::new("/x/.qontain/run"));
    assert_eq!(paths.run_dir("a"), Path::new("/x/.qontain/run/a"));
}
