//! Server-sent events, parsed from a response arriving in arbitrary chunks
//! and written back out once the broker has handled each one.
//!
//! Lines end in `\n` or `\r\n`; a blank line ends an event; a line starting
//! with `:` is a comment. An event cut off by the end of the stream is
//! dropped, as the event-stream format requires.

/// The field names the format defines; any other field is ignored.
const DATA: &str = "data";
const EVENT: &str = "event";
const ID: &str = "id";
const RETRY: &str = "retry";

/// One complete event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Event {
    /// The event type, when not the default `message`.
    pub event: Option<String>,
    /// The `data` lines, joined with `\n`; `None` without any.
    pub data: Option<String>,
    pub id: Option<String>,
    pub retry: Option<String>,
}

/// What the stream carried, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Item {
    Comment(String),
    Event(Event),
}

/// An event being read: its fields so far.
#[derive(Debug, Default)]
struct Pending {
    event: Event,
    data_lines: Vec<String>,
    has_field: bool,
}

/// Turns chunks of a stream into [`Item`]s.
#[derive(Debug, Default)]
pub(super) struct Parser {
    /// The start of a line whose end has not arrived.
    partial: Vec<u8>,
    pending: Pending,
}

impl Parser {
    /// The items completed by `chunk`.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Item> {
        let mut items = Vec::new();
        let mut rest = chunk;
        while let Some(end) = rest.iter().position(|b| *b == b'\n') {
            self.partial.extend_from_slice(&rest[..end]);
            rest = &rest[end + 1..];
            let mut line = std::mem::take(&mut self.partial);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if let Some(item) = self.line(&String::from_utf8_lossy(&line)) {
                items.push(item);
            }
        }
        self.partial.extend_from_slice(rest);
        items
    }

    fn line(&mut self, line: &str) -> Option<Item> {
        if line.is_empty() {
            let pending = std::mem::take(&mut self.pending);
            if !pending.has_field {
                return None;
            }
            let mut event = pending.event;
            event.data = (!pending.data_lines.is_empty()).then(|| pending.data_lines.join("\n"));
            return Some(Item::Event(event));
        }
        if let Some(comment) = line.strip_prefix(':') {
            return Some(Item::Comment(comment.to_string()));
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value).to_string();
        let pending = &mut self.pending;
        match field {
            DATA => pending.data_lines.push(value),
            EVENT => pending.event.event = Some(value),
            ID => pending.event.id = Some(value),
            RETRY => pending.event.retry = Some(value),
            _ => return None,
        }
        pending.has_field = true;
        None
    }
}

/// Every complete item of a whole buffered stream.
pub(super) fn parse_all(body: &[u8]) -> Vec<Item> {
    Parser::default().push(body)
}

impl Event {
    /// An unnamed event carrying `data`.
    pub fn data(data: impl Into<String>) -> Self {
        Self {
            data: Some(data.into()),
            ..Self::default()
        }
    }

    /// The event in the event-stream format, ending with its blank line.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        for (field, value) in [(EVENT, &self.event), (ID, &self.id), (RETRY, &self.retry)] {
            if let Some(value) = value {
                out.push_str(&format!("{field}: {value}\n"));
            }
        }
        for line in self.data.iter().flat_map(|d| d.split('\n')) {
            out.push_str(&format!("{DATA}: {line}\n"));
        }
        out.push('\n');
        out
    }
}

/// A comment (a keep-alive, say) in the event-stream format.
pub(super) fn encode_comment(text: &str) -> String {
    format!(":{text}\n\n")
}

#[cfg(test)]
mod tests;
