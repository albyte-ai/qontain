use super::*;
use rstest::rstest;

#[rstest]
#[case::argument("argument")]
#[case::environment_entry("environment entry")]
fn an_interior_nul_byte_is_an_error_naming_the_string(#[case] what: &str) {
    let err = cstrings(&["ok".into(), "bad\0".into()], what).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("{what} contains a NUL byte: \"bad\\0\"")
    );
}

#[test]
fn pointer_arrays_point_at_each_string_and_end_with_null() {
    let items = cstrings(&["a".into(), "b".into()], "argument").unwrap();
    let pointers = pointer_array(&items);
    assert_eq!(pointers.len(), 3);
    assert_eq!(pointers[0], items[0].as_ptr());
    assert_eq!(pointers[1], items[1].as_ptr());
    assert!(pointers[2].is_null());
}

#[test]
fn port_maps_are_host_colon_guest() {
    let map = PortMap {
        host_port: 8080,
        guest_port: 80,
    };
    assert_eq!(map.to_mapping_string(), "8080:80");
}
