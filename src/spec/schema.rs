//! Minimal JSON-Schema-subset validator for channel payload contracts.
//!
//! Supports the constructs channel contracts actually need — `type`,
//! `properties`, `required`, `items`, `enum` — without pulling a full
//! JSON Schema engine into the supply chain. Unknown keywords are ignored
//! (permissive forward compatibility, like real JSON Schema).

use serde_json::Value;

/// Validate `payload` against `schema`. Returns the list of violations
/// (empty = valid). Paths are JSON-pointer-ish for readable errors.
pub fn validate(schema: &Value, payload: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    validate_at(schema, payload, "$", &mut errors);
    errors
}

fn validate_at(schema: &Value, payload: &Value, path: &str, errors: &mut Vec<String>) {
    let Some(schema_obj) = schema.as_object() else {
        // Non-object schema (e.g. `true`) accepts everything.
        return;
    };

    // enum: payload must equal one of the listed values
    if let Some(allowed) = schema_obj.get("enum").and_then(|v| v.as_array())
        && !allowed.contains(payload)
    {
        errors.push(format!("{}: value not in enum {:?}", path, allowed));
        return;
    }

    // type check
    if let Some(expected) = schema_obj.get("type").and_then(|v| v.as_str()) {
        let actual = type_name(payload);
        let matches = match expected {
            // JSON Schema: integers are also numbers
            "number" => actual == "number" || actual == "integer",
            other => actual == other,
        };
        if !matches {
            errors.push(format!(
                "{}: expected type '{}', got '{}'",
                path, expected, actual
            ));
            return;
        }
    }

    // object: required + properties
    if let Some(obj) = payload.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(|v| v.as_array()) {
            for key in required.iter().filter_map(|v| v.as_str()) {
                if !obj.contains_key(key) {
                    errors.push(format!("{}: missing required property '{}'", path, key));
                }
            }
        }
        if let Some(props) = schema_obj.get("properties").and_then(|v| v.as_object()) {
            for (key, prop_schema) in props {
                if let Some(child) = obj.get(key) {
                    validate_at(prop_schema, child, &format!("{}.{}", path, key), errors);
                }
            }
        }
    }

    // array: items
    if let Some(arr) = payload.as_array()
        && let Some(items_schema) = schema_obj.get("items")
    {
        for (i, item) in arr.iter().enumerate() {
            validate_at(items_schema, item, &format!("{}[{}]", path, i), errors);
        }
    }
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::validate;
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
        let schema = json!({"type": "number"});
        assert!(validate(&schema, &json!(42)).is_empty());
    }

    #[test]
    fn number_does_not_satisfy_integer() {
        let schema = json!({"type": "integer"});
        assert!(!validate(&schema, &json!(1.5)).is_empty());
    }

    #[test]
    fn enum_constrains_values() {
        let schema = json!({"enum": ["draft", "final"]});
        assert!(validate(&schema, &json!("draft")).is_empty());
        assert!(!validate(&schema, &json!("wip")).is_empty());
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
    fn non_object_schema_accepts_anything() {
        assert!(validate(&serde_json::json!(true), &json!({"x": 1})).is_empty());
    }

    #[test]
    fn unknown_keywords_ignored() {
        let schema = json!({"type": "string", "minLength": 5, "format": "email"});
        // minLength/format not implemented -> ignored, type still checked
        assert!(validate(&schema, &json!("hi")).is_empty());
        assert!(!validate(&schema, &json!(42)).is_empty());
    }
}
