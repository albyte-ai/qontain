use super::*;
use std::os::unix::fs::PermissionsExt;

type Doc = HashMap<String, u64>;

#[test]
fn updates_from_many_threads_are_all_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("doc.json");
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || {
                let store = JsonFileStore::<Doc>::new(path).unwrap();
                for _ in 0..10 {
                    store
                        .update(|d| *d.entry("n".into()).or_default() += 1)
                        .unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let store = JsonFileStore::<Doc>::new(path.clone()).unwrap();
    assert_eq!(store.load().unwrap()["n"], 160);
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, PRIVATE_FILE_MODE);
}

#[test]
fn a_corrupt_document_is_moved_aside_and_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("doc.json");
    fs::write(&path, "{ not json").unwrap();
    let store = JsonFileStore::<Doc>::new(path.clone()).unwrap();

    let err = store.load().unwrap_err().to_string();
    assert!(err.contains("corrupt"), "{err}");
    assert_eq!(
        fs::read_to_string(corrupt_path(&path)).unwrap(),
        "{ not json"
    );
    assert!(store.load().unwrap().is_empty());
    store.update(|d| d.insert("a".into(), 1)).unwrap();
    assert_eq!(store.load().unwrap()["a"], 1);
}

#[test]
fn atomic_writes_leave_no_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.json");
    write_atomic(&path, b"1").unwrap();
    write_atomic(&path, b"2").unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "2");
    let names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["x.json"]);
}

#[test]
fn a_temp_file_left_by_a_crashed_writer_does_not_block_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.json");
    let leftover = dir
        .path()
        .join(format!("x.json.tmp.{}.0", std::process::id()));
    fs::write(&leftover, "stale").unwrap();
    write_atomic(&path, b"1").unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "1");
    assert_eq!(fs::read_to_string(&leftover).unwrap(), "stale");
}
