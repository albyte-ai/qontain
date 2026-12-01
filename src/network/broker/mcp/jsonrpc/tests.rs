use super::*;
use rstest::rstest;
use serde_json::json;

fn parsed(value: Value) -> Result<Message, Malformed> {
    Message::parse(value.to_string().as_bytes())
}

#[rstest]
#[case::request(json!({"jsonrpc":"2.0","id":7,"method":"tools/list"}), Kind::Request { id: json!(7) })]
#[case::request_with_a_string_id(json!({"jsonrpc":"2.0","id":"a","method":"ping"}), Kind::Request { id: json!("a") })]
#[case::request_with_a_negative_id(json!({"jsonrpc":"2.0","id":-3,"method":"ping"}), Kind::Request { id: json!(-3) })]
#[case::request_with_an_id_above_i64(
    json!({"jsonrpc":"2.0","id":u64::MAX,"method":"ping"}),
    Kind::Request { id: json!(u64::MAX) }
)]
#[case::notification(json!({"jsonrpc":"2.0","method":"notifications/initialized"}), Kind::Notification)]
#[case::result(json!({"jsonrpc":"2.0","id":7,"result":{}}), Kind::Response { id: json!(7) })]
#[case::error(json!({"jsonrpc":"2.0","id":7,"error":{"code":1}}), Kind::Response { id: json!(7) })]
#[case::error_to_an_unreadable_id(json!({"jsonrpc":"2.0","id":null,"error":{"code":1}}), Kind::Response { id: Value::Null })]
fn each_message_is_told_apart_by_its_method_and_id(#[case] value: Value, #[case] kind: Kind) {
    let message = parsed(value.clone()).unwrap();
    assert_eq!(message.kind, kind);
    assert_eq!(Value::Object(message.object.clone()), value);
    assert_eq!(message.to_json(), value.to_string());
}

#[rstest]
#[case::batch(json!([{"jsonrpc":"2.0","id":1,"method":"ping"}]))]
#[case::not_an_object(json!("ping"))]
#[case::no_version(json!({"id":1,"method":"ping"}))]
#[case::another_version(json!({"jsonrpc":"1.0","id":1,"method":"ping"}))]
#[case::empty_method(json!({"jsonrpc":"2.0","id":1,"method":""}))]
#[case::empty_notification_method(json!({"jsonrpc":"2.0","method":""}))]
#[case::method_not_a_string(json!({"jsonrpc":"2.0","id":1,"method":5}))]
#[case::null_request_id(json!({"jsonrpc":"2.0","id":null,"method":"ping"}))]
#[case::fractional_id(json!({"jsonrpc":"2.0","id":1.5,"method":"ping"}))]
#[case::object_id(json!({"jsonrpc":"2.0","id":{},"method":"ping"}))]
#[case::neither_method_nor_id(json!({"jsonrpc":"2.0"}))]
#[case::result_and_error(json!({"jsonrpc":"2.0","id":1,"result":{},"error":{}}))]
#[case::neither_result_nor_error(json!({"jsonrpc":"2.0","id":1}))]
#[case::null_id_result(json!({"jsonrpc":"2.0","id":null,"result":{}}))]
#[case::params_not_an_object(json!({"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}))]
fn anything_but_one_message_is_refused(#[case] value: Value) {
    assert_eq!(parsed(value), Err(Malformed::NotJsonRpc));
}

#[test]
fn a_body_that_is_not_json_is_a_parse_error() {
    assert_eq!(Message::parse(b"{not json"), Err(Malformed::NotJson));
}

#[rstest]
#[case::tool(json!({"name":"search","uri":"x://y"}), Some("search"))]
#[case::resource(json!({"uri":"x://y"}), Some("x://y"))]
#[case::none(json!({"cursor":"c"}), None)]
#[case::not_a_string(json!({"name":5}), None)]
fn the_name_is_params_name_else_params_uri(#[case] params: Value, #[case] name: Option<&str>) {
    let message = parsed(json!({"jsonrpc":"2.0","id":1,"method":"m","params":params})).unwrap();
    assert_eq!(message.name(), name);
}

#[test]
fn a_message_without_params_has_no_name_and_no_params() {
    let mut message = parsed(json!({"jsonrpc":"2.0","method":"m"})).unwrap();
    assert_eq!(message.name(), None);
    assert_eq!(message.params(), None);
    assert_eq!(message.params_mut(), None);
    assert_eq!(message.id(), None);
    assert_eq!(message.result(), None);
    assert_eq!(message.result_mut(), None);
}

#[test]
fn a_result_can_be_read_and_rewritten_in_place() {
    let mut message = parsed(json!({"jsonrpc":"2.0","id":2,"result":{"tools":[]}})).unwrap();
    assert_eq!(message.id(), Some(&json!(2)));
    message.result_mut().unwrap()["tools"] = json!(["x"]);
    assert_eq!(message.result(), Some(&json!({"tools":["x"]})));
}

#[test]
fn an_error_response_answers_its_id_or_null() {
    let data = json!({"qontain":{}});
    assert_eq!(
        error_response(Some(&json!(3)), -1, "no", data.clone()),
        json!({"jsonrpc":"2.0","id":3,"error":{"code":-1,"message":"no","data":data}})
    );
    assert_eq!(
        error_response(None, -1, "no", Value::Null)["id"],
        Value::Null
    );
}

#[test]
fn the_brokers_own_messages_parse_back_as_what_they_are() {
    let mut params = Map::new();
    params.insert("cursor".into(), "c".into());
    let built = [
        request("qontain-1", "tools/list", params.clone()),
        notification("notifications/cancelled", params),
        error(&json!(9), -32601, "nope"),
    ];
    for message in built {
        let reparsed = Message::parse(message.to_json().as_bytes()).unwrap();
        assert_eq!(reparsed, message);
    }
}
