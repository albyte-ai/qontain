use super::*;
use serde_json::json;

fn tool(name: &str, description: &str) -> (String, Map<String, Value>) {
    let definition = json!({"name": name, "description": description});
    (name.to_string(), definition.as_object().unwrap().clone())
}

#[test]
fn nothing_is_known_before_a_list_is_seen() {
    let catalog = Catalog::default();
    assert_eq!(catalog.lookup("a", "issues", "search"), Known::Nothing);
}

#[test]
fn a_listed_tool_is_known_by_its_last_definition_for_that_agent_and_server() {
    let catalog = Catalog::default();
    catalog.record("a", "issues", true, &[tool("search", "v1")]);
    catalog.record("a", "issues", false, &[tool("get_issue", "v1")]);
    catalog.record("a", "issues", false, &[tool("search", "v2")]);

    assert_eq!(
        catalog.lookup("a", "issues", "search"),
        Known::Listed(tool("search", "v2").1)
    );
    assert_eq!(
        catalog.lookup("a", "issues", "get_issue"),
        Known::Listed(tool("get_issue", "v1").1)
    );
    assert_eq!(catalog.lookup("a", "issues", "delete"), Known::Unlisted);
    assert_eq!(catalog.lookup("b", "issues", "search"), Known::Nothing);
    assert_eq!(catalog.lookup("a", "wiki", "search"), Known::Nothing);
}

#[test]
fn a_first_page_starts_the_list_over() {
    let catalog = Catalog::default();
    catalog.record("a", "issues", true, &[tool("search", "v1")]);
    catalog.record("a", "issues", true, &[tool("get_issue", "v1")]);

    assert_eq!(catalog.lookup("a", "issues", "search"), Known::Unlisted);
    assert!(matches!(
        catalog.lookup("a", "issues", "get_issue"),
        Known::Listed(_)
    ));
}

#[test]
fn an_empty_list_is_known_and_lists_nothing() {
    let catalog = Catalog::default();
    catalog.record("a", "issues", true, &[]);
    assert_eq!(catalog.lookup("a", "issues", "search"), Known::Unlisted);
}

#[test]
fn a_catalog_whose_lock_was_poisoned_keeps_working() {
    let catalog = Catalog::default();
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = catalog.tools.lock().unwrap();
        panic!("a request handler panicked while holding the catalog");
    }));
    assert!(poisoned.is_err());

    catalog.record("a", "issues", true, &[tool("search", "v1")]);

    assert!(matches!(
        catalog.lookup("a", "issues", "search"),
        Known::Listed(_)
    ));
}
