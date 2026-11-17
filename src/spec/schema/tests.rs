use super::{check, validate};
use rstest::rstest;
use serde_json::{Value, json};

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
    assert_eq!(
        validate(&json!(false), &json!({"x": 1})),
        ["$: no value is allowed here"]
    );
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

#[rstest]
#[case::shorter_than_min_length(json!({"minLength": 2}), json!("a"), false)]
#[case::at_min_length(json!({"minLength": 2}), json!("ab"), true)]
#[case::lengths_count_characters(json!({"maxLength": 3}), json!("héé"), true)]
#[case::longer_than_max_length(json!({"maxLength": 3}), json!("abcd"), false)]
#[case::below_minimum(json!({"minimum": 0}), json!(-0.1), false)]
#[case::at_minimum(json!({"minimum": 0}), json!(0), true)]
#[case::at_maximum(json!({"maximum": 1}), json!(1), true)]
#[case::above_maximum(json!({"maximum": 1}), json!(2), false)]
#[case::below_exclusive_minimum(json!({"exclusiveMinimum": 0}), json!(-1), false)]
#[case::at_exclusive_minimum(json!({"exclusiveMinimum": 0}), json!(0), false)]
#[case::above_exclusive_minimum(json!({"exclusiveMinimum": 0}), json!(0.5), true)]
#[case::below_exclusive_maximum(json!({"exclusiveMaximum": 1}), json!(0.5), true)]
#[case::at_exclusive_maximum(json!({"exclusiveMaximum": 1}), json!(1), false)]
#[case::fewer_than_min_items(json!({"minItems": 1}), json!([]), false)]
#[case::at_min_items(json!({"minItems": 1}), json!([1]), true)]
#[case::at_max_items(json!({"maxItems": 2}), json!([1, 2]), true)]
#[case::more_than_max_items(json!({"maxItems": 2}), json!([1, 2, 3]), false)]
fn bounds_admit_their_limit_and_refuse_values_past_it(
    #[case] schema: Value,
    #[case] payload: Value,
    #[case] is_valid: bool,
) {
    check(&schema).unwrap();
    let errors = validate(&schema, &payload);
    assert_eq!(
        errors.is_empty(),
        is_valid,
        "{schema} {payload}: {errors:?}"
    );
}

#[rstest]
#[case::boolean(json!(true), "boolean")]
#[case::integer(json!(3), "integer")]
#[case::negative_integer(json!(-3), "integer")]
#[case::integer_above_i64(json!(u64::MAX), "integer")]
#[case::fraction(json!(1.5), "number")]
#[case::string(json!("x"), "string")]
#[case::array(json!([]), "array")]
#[case::object(json!({}), "object")]
fn a_type_mismatch_names_the_type_received(#[case] payload: Value, #[case] received: &str) {
    let errors = validate(&json!({"type": "null"}), &payload);
    assert_eq!(
        errors,
        [format!("$: expected type 'null', got '{received}'")]
    );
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

#[rstest]
#[case::unknown_type(json!({"type": "strng"}), "$: unknown type \"strng\"")]
#[case::empty_type_list(json!({"type": []}), "$: 'type'")]
#[case::numeric_type(json!({"type": 7}), "$: 'type'")]
#[case::not_a_schema(json!("string"), "$: a schema must be an object or a boolean")]
#[case::empty_enum(json!({"enum": []}), "$: 'enum' must be a non-empty array")]
#[case::non_object_properties(json!({"properties": []}), "$: 'properties' must be an object")]
#[case::malformed_property(json!({"properties": {"x": 5}}), "$.x: a schema must be")]
#[case::required_not_names(json!({"required": "topic"}), "$: 'required' must be an array of property names")]
#[case::required_non_strings(json!({"required": [1]}), "$: 'required' must be an array of property names")]
#[case::malformed_additional(json!({"additionalProperties": 1}), "$.additionalProperties: a schema must be")]
#[case::tuple_items(json!({"items": [{"type": "string"}]}), "tuple form is not supported")]
#[case::malformed_items(json!({"items": 1}), "$[]: a schema must be")]
#[case::negative_length(json!({"minLength": -1}), "$: 'minLength' must be a non-negative integer")]
#[case::fractional_count(json!({"maxItems": 1.5}), "$: 'maxItems' must be a non-negative integer")]
#[case::textual_bound(json!({"minimum": "1"}), "$: 'minimum' must be a number")]
#[case::non_string_pattern(json!({"pattern": 1}), "$: 'pattern' must be a string")]
#[case::invalid_pattern(json!({"pattern": "("}), "$: invalid pattern")]
fn malformed_schemas_are_rejected_with_where_and_why(#[case] schema: Value, #[case] message: &str) {
    let err = check(&schema).unwrap_err().to_string();
    assert!(err.contains(message), "{schema}: {err}");
}

#[test]
fn well_formed_schemas_with_every_keyword_and_annotation_pass() {
    check(&json!(true)).unwrap();
    check(&json!({
        "title": "t", "description": "d",
        "type": ["object", "null"], "enum": [1], "const": 1,
        "properties": {"x": {"type": "string", "minLength": 0, "maxLength": 3, "pattern": "^a"}},
        "required": ["x"], "additionalProperties": false,
        "items": {"type": "number", "minimum": 0, "maximum": 1.5,
                  "exclusiveMinimum": -1, "exclusiveMaximum": 2},
        "minItems": 0, "maxItems": 2,
    }))
    .unwrap();
}
