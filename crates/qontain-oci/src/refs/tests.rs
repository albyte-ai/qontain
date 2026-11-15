use super::*;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct V {
    n: u32,
}

fn reference(image: &str) -> ImageReference {
    ImageReference::parse(image).unwrap()
}

fn index() -> (tempfile::TempDir, RefIndex) {
    let dir = tempfile::tempdir().unwrap();
    let index = RefIndex::new(dir.path()).unwrap();
    (dir, index)
}

#[test]
fn references_that_sanitize_alike_get_their_own_entries() {
    let (_dir, index) = index();
    let get = |s| index.get::<V>(&reference(s)).map(|v| v.n);
    index.set(&reference("a/b:c"), V { n: 1 }).unwrap();
    index.set(&reference("a/b_c"), V { n: 2 }).unwrap();
    index.set(&reference("a_b:c"), V { n: 3 }).unwrap();
    assert_eq!(get("a/b:c"), Some(1));
    assert_eq!(get("a/b_c"), Some(2));
    assert_eq!(get("a_b:c"), Some(3));
}

#[test]
fn spellings_of_one_image_share_an_entry() {
    let (_dir, index) = index();
    index.set(&reference("alpine"), V { n: 4 }).unwrap();
    for spelling in ["alpine:latest", "docker.io/library/alpine"] {
        assert_eq!(
            index.get::<V>(&reference(spelling)),
            Some(V { n: 4 }),
            "{spelling}"
        );
    }
    index
        .set(&reference("docker.io/alpine"), V { n: 5 })
        .unwrap();
    assert_eq!(
        index.list::<V>().unwrap(),
        [(
            "registry-1.docker.io/library/alpine:latest".to_string(),
            V { n: 5 }
        )]
    );
}

#[test]
fn an_entry_is_listed_by_reference_in_order_and_leaves_no_temp_files() {
    let (dir, index) = index();
    index.set(&reference("b"), V { n: 2 }).unwrap();
    index.set(&reference("a"), V { n: 1 }).unwrap();
    let listed: Vec<(String, u32)> = index
        .list::<V>()
        .unwrap()
        .into_iter()
        .map(|(r, v)| (r, v.n))
        .collect();
    assert_eq!(
        listed,
        [
            ("registry-1.docker.io/library/a:latest".to_string(), 1),
            ("registry-1.docker.io/library/b:latest".to_string(), 2)
        ]
    );
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| n.ends_with(".json")), "{names:?}");
}

#[test]
fn files_that_are_not_entries_are_not_listed_or_read() {
    let (dir, index) = index();
    index.set(&reference("real"), V { n: 1 }).unwrap();
    let real = index.path(&reference("real").canonical());
    std::fs::write(dir.path().join("notes.txt"), "not an entry").unwrap();
    std::fs::create_dir(dir.path().join("dir.json")).unwrap();
    std::fs::write(dir.path().join("garbage.json"), "{").unwrap();
    std::fs::copy(&real, dir.path().join("renamed.json")).unwrap();
    std::fs::write(
        index.path(&reference("other").canonical()),
        serde_json::to_vec(&Record {
            reference: "registry-1.docker.io/library/real:latest".into(),
            value: V { n: 9 },
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(index.list::<V>().unwrap().len(), 1);
    assert_eq!(
        index.get::<V>(&reference("other")),
        None,
        "an entry for another reference"
    );
    assert_eq!(index.get::<V>(&reference("missing")), None);
}

#[test]
fn listing_a_vanished_index_is_an_error() {
    let (dir, index) = index();
    drop(dir);
    assert!(index.list::<V>().is_err());
}
