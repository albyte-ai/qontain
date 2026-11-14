use super::*;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct V {
    n: u32,
}

#[test]
fn references_never_collide_and_aliases_share_an_entry() {
    let dir = tempfile::tempdir().unwrap();
    let index = RefIndex::new(dir.path()).unwrap();
    let parse = |s| ImageReference::parse(s).unwrap();
    let get = |s| index.get::<V>(&parse(s)).map(|v| v.n);
    index.set(&parse("a/b:c"), V { n: 1 }).unwrap();
    index.set(&parse("a/b_c"), V { n: 2 }).unwrap();
    index.set(&parse("a_b:c"), V { n: 3 }).unwrap();
    assert_eq!(get("a/b:c"), Some(1));
    assert_eq!(get("a/b_c"), Some(2));
    assert_eq!(get("a_b:c"), Some(3));

    index.set(&parse("alpine"), V { n: 4 }).unwrap();
    assert_eq!(get("alpine:latest"), Some(4));
    assert_eq!(get("docker.io/library/alpine"), Some(4));
    assert_eq!(index.list::<V>().unwrap().len(), 4);
    assert_eq!(
        fs_names(dir.path())
            .iter()
            .filter(|n| n.contains(".tmp"))
            .count(),
        0,
        "no temp files left"
    );
}

fn fs_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}
