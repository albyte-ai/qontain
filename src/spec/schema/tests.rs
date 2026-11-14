use super::{check, validate};
use serde_json::json;

#[test]
fn accepts_matching_object() {
    let schema = json!({
        "type": "object",
        "required": ["topic", "confidence"],
        "properties": {
            "topic": {"type": "string"},
            "confidence": {"type": "number"},
            "sources": {"type": "array", "items": {"type": "string"}}
        }
    });
    let payload = json!({
        "topic": "market analysis",
        "confidence": 0.92,
        "sources": ["a.com", "b.com"]
    });
    check(&schema).unwrap();
    assert!(validate(&schema, &payload).is_empty());
}

#[test]
fn rejects_missing_required() {
    let schema = json!({"type": "object", "required": ["topic"]});
    let errors = validate(&schema, &json!({"other": 1}));
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("missing required property 'topic'"));
}

#[test]
fn rejects_wrong_type() {
    let schema = json!({"type": "object", "properties": {"n": {"type": "number"}}});
    let errors = validate(&schema, &json!({"n": "not a number"}));
    assert!(errors[0].contains("expected type 'number'"));
}

#[test]
fn integer_satisfies_number() {
    assert!(validate(&json!({"type": "number"}), &json!(42)).is_empty());
}

#[test]
fn number_does_not_satisfy_integer() {
    let schema = json!({"type": "integer"});
    assert!(!validate(&schema, &json!(1.5)).is_empty());
    assert!(validate(&schema, &json!(2.0)).is_empty());
}

#[test]
fn enum_and_const_constrain_values() {
    let schema = json!({"enum": ["draft", "final"]});
    assert!(validate(&schema, &json!("draft")).is_empty());
    assert!(!validate(&schema, &json!("wip")).is_empty());
    let schema = json!({"const": 3});
    assert!(validate(&schema, &json!(3)).is_empty());
    assert!(!validate(&schema, &json!(4)).is_empty());
}

#[test]
fn array_items_validated_with_index_paths() {
    let schema = json!({"type": "array", "items": {"type": "string"}});
    let errors = validate(&schema, &json!(["ok", 7, "fine", false]));
    assert_eq!(errors.len(), 2);
    assert!(errors[0].contains("$[1]"));
    assert!(errors[1].contains("$[3]"));
}

#[test]
fn nested_paths_in_errors() {
    let schema = json!({
        "type": "object",
        "properties": {"meta": {"type": "object", "required": ["id"]}}
    });
    let errors = validate(&schema, &json!({"meta": {}}));
    assert!(errors[0].contains("$.meta"));
}

#[test]
fn true_schema_accepts_and_false_schema_rejects() {
    assert!(validate(&json!(true), &json!({"x": 1})).is_empty());
    assert!(!validate(&json!(false), &json!({"x": 1})).is_empty());
    let schema = json!({"type": "object", "properties": {"secret": false}});
    assert!(validate(&schema, &json!({"other": 1})).is_empty());
    assert!(!validate(&schema, &json!({"secret": 1})).is_empty());
}

#[test]
fn type_arrays_accept_any_listed_type() {
    let schema = json!({"type": ["string", "null"]});
    check(&schema).unwrap();
    assert!(validate(&schema, &json!("x")).is_empty());
    assert!(validate(&schema, &json!(null)).is_empty());
    let errors = validate(&schema, &json!(1));
    assert!(errors[0].contains("[\"string\",\"null\"]"), "{errors:?}");
}

#[test]
fn additional_properties_false_and_schema() {
    let closed = json!({"type": "object", "properties": {"a": {}}, "additionalProperties": false});
    assert!(validate(&closed, &json!({"a": 1})).is_empty());
    let errors = validate(&closed, &json!({"a": 1, "b": 2}));
    assert!(
        errors[0].contains("property 'b' is not allowed"),
        "{errors:?}"
    );

    let typed = json!({"type": "object", "additionalProperties": {"type": "number"}});
    assert!(validate(&typed, &json!({"x": 1, "y": 2.5})).is_empty());
    assert!(!validate(&typed, &json!({"x": "one"})).is_empty());
}

#[test]
fn length_range_and_count_bounds() {
    let s = json!({"type": "string", "minLength": 2, "maxLength": 3});
    assert!(!validate(&s, &json!("a")).is_empty());
    assert!(validate(&s, &json!("ab")).is_empty());
    assert!(
        validate(&s, &json!("héé")).is_empty(),
        "lengths count characters"
    );
    assert!(!validate(&s, &json!("abcd")).is_empty());

    let n = json!({"minimum": 0, "maximum": 1, "exclusiveMaximum": 1});
    assert!(validate(&n, &json!(0)).is_empty());
    assert!(!validate(&n, &json!(-0.1)).is_empty());
    assert!(!validate(&n, &json!(1)).is_empty());

    let a = json!({"type": "array", "minItems": 1, "maxItems": 2});
    assert!(!validate(&a, &json!([])).is_empty());
    assert!(validate(&a, &json!([1, 2])).is_empty());
    assert!(!validate(&a, &json!([1, 2, 3])).is_empty());
}

#[test]
fn pattern_is_enforced() {
    let schema = json!({"type": "string", "pattern": "^[a-z]+$"});
    check(&schema).unwrap();
    assert!(validate(&schema, &json!("abc")).is_empty());
    assert!(!validate(&schema, &json!("ab1")).is_empty());
    assert!(check(&json!({"pattern": "("})).is_err());
}

#[test]
fn unsupported_keywords_are_rejected() {
    for schema in [
        json!({"type": "string", "format": "email"}),
        json!({"$ref": "#/defs/x"}),
        json!({"oneOf": [{"type": "string"}]}),
        json!({"properties": {"x": {"anyOf": []}}}),
    ] {
        let err = check(&schema).unwrap_err().to_string();
        assert!(err.contains("unsupported schema keyword"), "{err}");
        assert!(
            !validate(&schema, &json!("x")).is_empty()
                || !validate(&schema, &json!({"x": 1})).is_empty(),
            "unchecked schema must fail closed: {schema}"
        );
    }
}

#[test]
fn malformed_schemas_are_rejected() {
    for schema in [
        json!({"type": "strng"}),
        json!({"type": []}),
        json!({"type": 7}),
        json!({"required": "topic"}),
        json!({"items": [{"type": "string"}]}),
        json!({"minLength": -1}),
        json!({"enum": []}),
        json!("string"),
    ] {
        assert!(check(&schema).is_err(), "{schema} accepted");
    }
}
