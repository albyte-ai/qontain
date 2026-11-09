//! Wire payload validation: a schema and a payload, separated by the first
//! newline. Checking any schema and validating any payload never panics; a
//! checked schema validates deterministically, and a keyword the validator
//! does not know is a violation rather than ignored.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qontain::spec::schema::{check, validate};
use serde_json::Value;

const KNOWN: &[&str] = &[
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "pattern",
    "$schema",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
];

fuzz_target!(|data: &str| {
    let (schema, payload) = data.split_once('\n').unwrap_or((data, "null"));
    let (Ok(schema), Ok(payload)) = (
        serde_json::from_str::<Value>(schema),
        serde_json::from_str::<Value>(payload),
    ) else {
        return;
    };
    let errors = validate(&schema, &payload);
    if let Value::Object(map) = &schema
        && map.keys().any(|k| !KNOWN.contains(&k.as_str()))
    {
        assert!(!errors.is_empty(), "an unknown keyword was ignored");
    }
    if check(&schema).is_ok() {
        assert_eq!(errors, validate(&schema, &payload));
        if schema == Value::Bool(true) {
            assert!(errors.is_empty());
        }
        if schema == Value::Bool(false) {
            assert!(!errors.is_empty());
        }
    }
});
