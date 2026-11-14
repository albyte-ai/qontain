use super::*;

#[test]
fn nul_bytes_are_errors() {
    assert!(cstrings(&["ok".into(), "bad\0".into()], "argument").is_err());
    let items = cstrings(&["a".into(), "b".into()], "argument").unwrap();
    let ptrs = pointer_array(&items);
    assert_eq!(ptrs.len(), 3);
    assert!(ptrs[2].is_null());
}
