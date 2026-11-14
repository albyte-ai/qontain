use super::*;

#[test]
fn globs() {
    assert!(glob(b"*.pyc", b"a.pyc"));
    assert!(!glob(b"*.pyc", b"d/a.pyc"));
    assert!(glob(b"**/*.pyc", b"d/e/a.pyc"));
    assert!(glob(b"**/*.pyc", b"a.pyc"));
    assert!(glob(b"data/**", b"data/x/y"));
    assert!(glob(b"te?t", b"test"));
    assert!(!glob(b"te?t", b"te/t"));
}

#[test]
fn ignore_rules() {
    let ignore = Ignore::parse(DEFAULT_IGNORES.iter().copied().chain([
        "# comment",
        "*.log",
        "build/",
        "/docs/*.md",
        "!keep.log",
    ]));
    let check = |path: &str, dir: bool| ignore.ignored(Path::new(path), dir);
    assert!(check(".git", true));
    assert!(check(".env", false));
    assert!(!check("lib/.env", false), "defaults are anchored");
    assert!(!check("lib/target", true), "defaults are anchored");
    assert!(check("x/y.log", false));
    assert!(!check("keep.log", false));
    assert!(check("build", true));
    assert!(
        !check("build", false),
        "trailing slash matches directories only"
    );
    assert!(check("docs/a.md", false));
    assert!(!check("x/docs/a.md", false));

    let reinclude = Ignore::parse(DEFAULT_IGNORES.iter().copied().chain(["!/.env"]));
    assert!(!reinclude.ignored(Path::new(".env"), false));
}
