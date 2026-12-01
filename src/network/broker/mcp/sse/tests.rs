use super::*;
use rstest::rstest;

const STREAM: &str = ": keep-alive\r\n\
id: 1\r\n\
event: message\r\n\
data: {\"a\":1}\r\n\
\r\n\
retry: 500\n\
data: line one\n\
data:line two\n\
unknown: ignored\n\
\n\
\n\
data\n\
\n";

fn expected() -> Vec<Item> {
    vec![
        Item::Comment(" keep-alive".into()),
        Item::Event(Event {
            event: Some("message".into()),
            data: Some("{\"a\":1}".into()),
            id: Some("1".into()),
            retry: None,
        }),
        Item::Event(Event {
            data: Some("line one\nline two".into()),
            retry: Some("500".into()),
            ..Event::default()
        }),
        Item::Event(Event::data("")),
    ]
}

#[test]
fn a_whole_stream_parses_into_its_comments_and_events() {
    assert_eq!(parse_all(STREAM.as_bytes()), expected());
}

#[test]
fn any_chunk_boundary_gives_the_same_items() {
    let bytes = STREAM.as_bytes();
    for split in 0..=bytes.len() {
        let mut parser = Parser::default();
        let mut items = parser.push(&bytes[..split]);
        items.extend(parser.push(&bytes[split..]));
        assert_eq!(items, expected(), "split at {split}");
    }
    let mut parser = Parser::default();
    let items: Vec<Item> = bytes.iter().flat_map(|b| parser.push(&[*b])).collect();
    assert_eq!(items, expected(), "one byte at a time");
}

#[rstest]
#[case::cut_off_event("data: {\"a\"")]
#[case::event_without_its_blank_line("data: x\n")]
#[case::only_unknown_fields("unknown: x\n\n")]
#[case::blank_lines("\n\r\n\n")]
fn an_incomplete_or_empty_event_yields_nothing(#[case] stream: &str) {
    assert_eq!(parse_all(stream.as_bytes()), []);
}

#[test]
fn an_event_without_data_keeps_its_other_fields() {
    let items = parse_all(b"id: 7\n\n");
    assert_eq!(
        items,
        [Item::Event(Event {
            id: Some("7".into()),
            ..Event::default()
        })]
    );
}

#[test]
fn only_one_space_after_the_colon_is_removed() {
    assert_eq!(
        parse_all(b"data:  two spaces\n\n"),
        [Item::Event(Event::data(" two spaces"))]
    );
}

#[test]
fn an_encoded_event_parses_back_to_itself() {
    let events = [
        Event::data("{\"jsonrpc\":\"2.0\"}"),
        Event {
            event: Some("message".into()),
            data: Some("a\nb".into()),
            id: Some("9".into()),
            retry: Some("10".into()),
        },
        Event {
            id: Some("only".into()),
            ..Event::default()
        },
    ];
    for event in events {
        let encoded = event.encode();
        assert!(encoded.ends_with("\n\n"), "{encoded:?}");
        assert_eq!(parse_all(encoded.as_bytes()), [Item::Event(event)]);
    }
    assert_eq!(
        Event::data("x").encode(),
        "data: x\n\n",
        "an unnamed event is just its data"
    );
}

#[test]
fn an_encoded_comment_parses_back_to_itself() {
    let encoded = encode_comment(" ping");
    assert_eq!(encoded, ": ping\n\n");
    assert_eq!(
        parse_all(encoded.as_bytes()),
        [Item::Comment(" ping".into())]
    );
}
