//! JSON Schema subset for wire payload contracts.
//!
//! Supported keywords: `type` (a name or an array of names), `enum`,
//! `const`, `properties`, `required`, `additionalProperties` (boolean or
//! schema), `items` (a single schema), `minItems`, `maxItems`, `minLength`,
//! `maxLength`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`
//! and `pattern`; `true` and `false` schemas; and the annotations `$schema`,
//! `$comment`, `title`, `description`, `default` and `examples`.
//!
//! Anything else (`$ref`, `oneOf`, `format`, ...) is refused by [`check`]
//! when the compose or broker file loads, because ignoring a keyword would
//! silently weaken the contract. [`validate`] fails closed on a schema that
//! was never checked: an unsupported keyword is reported as a violation.

use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

const KEYWORDS: &[&str] = &[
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
];

const ANNOTATIONS: &[&str] = &[
    "$schema",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
];

const TYPES: &[&str] = &[
    "null", "boolean", "integer", "number", "string", "array", "object",
];

/// Largest compiled `pattern`, so a schema cannot make the broker build an
/// enormous automaton.
const PATTERN_SIZE_LIMIT: usize = 1 << 20;
/// Compiled patterns kept before the cache starts over.
const PATTERN_CACHE_CAPACITY: usize = 256;

/// Check that `schema` only uses supported keywords with well-formed values.
pub fn check(schema: &Value) -> anyhow::Result<()> {
    check_at(schema, "$")
}

fn check_at(schema: &Value, path: &str) -> anyhow::Result<()> {
    let obj = match schema {
        Value::Bool(_) => return Ok(()),
        Value::Object(obj) => obj,
        _ => anyhow::bail!("{path}: a schema must be an object or a boolean"),
    };
    for (key, value) in obj {
        match key.as_str() {
            "type" => check_type(value, path)?,
            "enum" => {
                if !value.as_array().is_some_and(|a| !a.is_empty()) {
                    anyhow::bail!("{path}: 'enum' must be a non-empty array");
                }
            }
            "const" => {}
            "properties" => {
                let props = value
                    .as_object()
                    .ok_or_else(|| anyhow::anyhow!("{path}: 'properties' must be an object"))?;
                for (name, prop) in props {
                    check_at(prop, &format!("{path}.{name}"))?;
                }
            }
            "required" => {
                if !value
                    .as_array()
                    .is_some_and(|a| a.iter().all(Value::is_string))
                {
                    anyhow::bail!("{path}: 'required' must be an array of property names");
                }
            }
            "additionalProperties" => check_at(value, &format!("{path}.additionalProperties"))?,
            "items" => {
                if value.is_array() {
                    anyhow::bail!(
                        "{path}: 'items' must be a single schema (tuple form is not supported)"
                    );
                }
                check_at(value, &format!("{path}[]"))?;
            }
            "minItems" | "maxItems" | "minLength" | "maxLength" => {
                if value.as_u64().is_none() {
                    anyhow::bail!("{path}: '{key}' must be a non-negative integer");
                }
            }
            "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => {
                if value.as_f64().is_none() {
                    anyhow::bail!("{path}: '{key}' must be a number");
                }
            }
            "pattern" => {
                let pattern = value
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("{path}: 'pattern' must be a string"))?;
                compile(pattern).map_err(|e| anyhow::anyhow!("{path}: invalid pattern: {e}"))?;
            }
            k if ANNOTATIONS.contains(&k) => {}
            other => anyhow::bail!(
                "{path}: unsupported schema keyword '{other}'; supported: {}",
                KEYWORDS.join(", ")
            ),
        }
    }
    Ok(())
}

fn check_type(value: &Value, path: &str) -> anyhow::Result<()> {
    let names: Vec<&Value> = match value {
        Value::String(_) => vec![value],
        Value::Array(names) if !names.is_empty() => names.iter().collect(),
        _ => anyhow::bail!("{path}: 'type' must be a type name or a non-empty array of them"),
    };
    for name in names {
        match name.as_str() {
            Some(n) if TYPES.contains(&n) => {}
            _ => anyhow::bail!(
                "{path}: unknown type {name}; expected one of {}",
                TYPES.join(", ")
            ),
        }
    }
    Ok(())
}

/// Validate `payload` against `schema`. Returns the violations (empty means
/// valid), each prefixed with a JSON-path-like location.
pub fn validate(schema: &Value, payload: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    validate_at(schema, payload, "$", &mut errors);
    errors
}

fn validate_at(schema: &Value, payload: &Value, path: &str, errors: &mut Vec<String>) {
    let schema_obj = match schema {
        Value::Bool(true) => return,
        Value::Bool(false) => {
            errors.push(format!("{path}: no value is allowed here"));
            return;
        }
        Value::Object(obj) => obj,
        _ => {
            errors.push(format!("{path}: invalid schema"));
            return;
        }
    };

    if let Some(key) = schema_obj
        .keys()
        .find(|k| !KEYWORDS.contains(&k.as_str()) && !ANNOTATIONS.contains(&k.as_str()))
    {
        errors.push(format!("{path}: schema keyword '{key}' is not supported"));
        return;
    }

    if let Some(allowed) = schema_obj.get("enum").and_then(Value::as_array)
        && !allowed.contains(payload)
    {
        errors.push(format!("{path}: value not in enum {allowed:?}"));
        return;
    }
    if let Some(expected) = schema_obj.get("const")
        && expected != payload
    {
        errors.push(format!("{path}: value must be {expected}"));
        return;
    }
    if let Some(expected) = schema_obj.get("type")
        && !type_matches(expected, payload)
    {
        errors.push(format!(
            "{path}: expected type {}, got '{}'",
            type_display(expected),
            type_name(payload)
        ));
        return;
    }

    match payload {
        Value::Number(n) => {
            validate_number(schema_obj, n.as_f64().unwrap_or(f64::NAN), path, errors)
        }
        Value::String(s) => validate_string(schema_obj, s, path, errors),
        Value::Array(items) => validate_array(schema_obj, items, path, errors),
        Value::Object(obj) => validate_object(schema_obj, obj, path, errors),
        _ => {}
    }
}

fn validate_number(schema: &Map<String, Value>, n: f64, path: &str, errors: &mut Vec<String>) {
    let bound = |key: &str| schema.get(key).and_then(Value::as_f64);
    if let Some(min) = bound("minimum")
        && n < min
    {
        errors.push(format!("{path}: {n} is less than the minimum {min}"));
    }
    if let Some(max) = bound("maximum")
        && n > max
    {
        errors.push(format!("{path}: {n} is greater than the maximum {max}"));
    }
    if let Some(min) = bound("exclusiveMinimum")
        && n <= min
    {
        errors.push(format!("{path}: {n} must be greater than {min}"));
    }
    if let Some(max) = bound("exclusiveMaximum")
        && n >= max
    {
        errors.push(format!("{path}: {n} must be less than {max}"));
    }
}

fn validate_string(schema: &Map<String, Value>, s: &str, path: &str, errors: &mut Vec<String>) {
    let len = s.chars().count() as u64;
    if let Some(min) = schema.get("minLength").and_then(Value::as_u64)
        && len < min
    {
        errors.push(format!("{path}: string is shorter than {min} characters"));
    }
    if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
        && len > max
    {
        errors.push(format!("{path}: string is longer than {max} characters"));
    }
    if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
        match compile(pattern) {
            Ok(re) if re.is_match(s) => {}
            Ok(_) => errors.push(format!("{path}: string does not match pattern {pattern:?}")),
            Err(e) => errors.push(format!("{path}: invalid pattern {pattern:?}: {e}")),
        }
    }
}

fn validate_array(
    schema: &Map<String, Value>,
    items: &[Value],
    path: &str,
    errors: &mut Vec<String>,
) {
    let len = items.len() as u64;
    if let Some(min) = schema.get("minItems").and_then(Value::as_u64)
        && len < min
    {
        errors.push(format!("{path}: array has fewer than {min} items"));
    }
    if let Some(max) = schema.get("maxItems").and_then(Value::as_u64)
        && len > max
    {
        errors.push(format!("{path}: array has more than {max} items"));
    }
    if let Some(items_schema) = schema.get("items") {
        for (i, item) in items.iter().enumerate() {
            validate_at(items_schema, item, &format!("{path}[{i}]"), errors);
        }
    }
}

fn validate_object(
    schema: &Map<String, Value>,
    obj: &Map<String, Value>,
    path: &str,
    errors: &mut Vec<String>,
) {
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for key in required.iter().filter_map(Value::as_str) {
            if !obj.contains_key(key) {
                errors.push(format!("{path}: missing required property '{key}'"));
            }
        }
    }
    let props = schema.get("properties").and_then(Value::as_object);
    for (key, value) in obj {
        let child = format!("{path}.{key}");
        match props.and_then(|p| p.get(key)) {
            Some(prop_schema) => validate_at(prop_schema, value, &child, errors),
            None => match schema.get("additionalProperties") {
                Some(Value::Bool(false)) => {
                    errors.push(format!("{path}: property '{key}' is not allowed"));
                }
                Some(extra) => validate_at(extra, value, &child, errors),
                None => {}
            },
        }
    }
}

fn type_matches(expected: &Value, payload: &Value) -> bool {
    match expected {
        Value::String(name) => is_type(name, payload),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .any(|name| is_type(name, payload)),
        _ => false,
    }
}

fn is_type(name: &str, payload: &Value) -> bool {
    match (name, payload) {
        ("null", Value::Null)
        | ("boolean", Value::Bool(_))
        | ("number", Value::Number(_))
        | ("string", Value::String(_))
        | ("array", Value::Array(_))
        | ("object", Value::Object(_)) => true,
        ("integer", Value::Number(n)) => {
            n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0)
        }
        _ => false,
    }
}

fn type_display(expected: &Value) -> String {
    match expected {
        Value::String(name) => format!("'{name}'"),
        other => other.to_string(),
    }
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Patterns are compiled once per process: the broker validates every
/// message on a wire against the same few schemas.
fn compile(pattern: &str) -> Result<regex::Regex, regex::Error> {
    static CACHE: OnceLock<Mutex<HashMap<String, regex::Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(re) = cache.lock().ok().and_then(|c| c.get(pattern).cloned()) {
        return Ok(re);
    }
    let re = regex::RegexBuilder::new(pattern)
        .size_limit(PATTERN_SIZE_LIMIT)
        .build()?;
    if let Ok(mut cache) = cache.lock() {
        if cache.len() >= PATTERN_CACHE_CAPACITY {
            cache.clear();
        }
        cache.insert(pattern.to_string(), re.clone());
    }
    Ok(re)
}

#[cfg(test)]
mod tests;
