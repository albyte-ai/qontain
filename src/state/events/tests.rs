use super::*;

#[test]
fn kinds_and_outcomes_serialize_as_snake_case() {
    for kind in EventKind::ALL {
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            serde_json::Value::String(kind.as_str().into())
        );
        assert_eq!(format!("{kind:<20}|").len(), 21);
    }
    assert_eq!(
        serde_json::to_value(Outcome::AllowedOverBudget).unwrap(),
        "allowed_over_budget"
    );
    assert!(Outcome::DeniedBudget.is_denial());
    assert!(!Outcome::AllowedOverBudget.is_denial());
    assert_eq!(EventKind::Mcp.as_str(), "mcp");
    assert!(Outcome::RejectedHeaderMismatch.is_denial());
    assert!(
        !Outcome::Cancelled.is_denial(),
        "the agent gave up; nothing was refused"
    );
}

#[test]
fn the_dashboard_highlights_every_outcome_that_is_not_plain_success() {
    let app = include_str!("../../dashboard/assets/app.js");
    for outcome in Outcome::ALL {
        let name = serde_json::to_value(outcome).unwrap();
        let quoted = format!("\"{}\"", name.as_str().unwrap());
        assert_eq!(
            app.contains(&quoted),
            outcome != Outcome::Ok,
            "dashboard highlight list out of sync for {quoted}"
        );
    }
    assert!(app.contains("\"egress_denied\""));
}

#[test]
fn a_non_object_detail_is_kept_next_to_the_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.jsonl");
    let log = EventLog::create_at("r", path.clone()).unwrap();
    log.append(EventKind::ToolCall, Outcome::Ok, "a", serde_json::json!(5));
    let events = EventLog::read_at(&path).unwrap();
    assert_eq!(events[0].outcome(), Some(Outcome::Ok));
    assert_eq!(events[0].detail["value"], 5);
}

#[test]
fn the_byte_cap_comes_from_the_environment_value_or_the_default() {
    assert_eq!(max_bytes_from(None), DEFAULT_MAX_BYTES);
    assert_eq!(max_bytes_from(Some("1024")), 1024);
    assert_eq!(max_bytes_from(Some("0")), DEFAULT_MAX_BYTES);
    assert_eq!(max_bytes_from(Some("big")), DEFAULT_MAX_BYTES);
}

#[test]
fn a_file_sink_is_cut_back_to_the_given_length() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sink");
    std::fs::write(&path, "abcdef").unwrap();
    let mut file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    Sink::truncate(&mut file, 3).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "abc");
}

/// A sink that takes `room` more bytes, then fails mid-write.
struct ShortSink {
    written: std::sync::Arc<Mutex<Vec<u8>>>,
    room: usize,
    truncates: bool,
}

impl Write for ShortSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.room == 0 {
            return Err(std::io::Error::other("disk full"));
        }
        let n = buf.len().min(self.room);
        self.room -= n;
        self.written.lock().unwrap().extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Sink for ShortSink {
    fn truncate(&mut self, len: u64) -> std::io::Result<()> {
        if !self.truncates {
            return Err(std::io::Error::other("cannot truncate"));
        }
        self.written.lock().unwrap().truncate(len as usize);
        Ok(())
    }
}

type Written = std::sync::Arc<Mutex<Vec<u8>>>;

fn short_sink(written: &Written, room: usize, truncates: bool) -> Box<dyn Sink> {
    Box::new(ShortSink {
        written: written.clone(),
        room,
        truncates,
    })
}

/// A log writing to a [`ShortSink`] with room for `room` bytes, and what
/// it wrote.
fn short_log(room: usize, truncates: bool) -> (EventLog, Written) {
    let written = Written::default();
    let log = EventLog {
        writer: Mutex::new(Writer {
            file: short_sink(&written, room, truncates),
            next_seq: 0,
            prev_hash: GENESIS_HASH.to_string(),
            bytes: 0,
            bodies_dropped: false,
            torn: false,
        }),
        run_id: "r".into(),
        path: PathBuf::from("/nonexistent/r.jsonl"),
        max_bytes: DEFAULT_MAX_BYTES,
        failing: AtomicBool::new(false),
    };
    (log, written)
}

fn lines(written: &Written) -> Vec<Vec<u8>> {
    written
        .lock()
        .unwrap()
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

fn append(log: &EventLog, agent: &str) -> Result<()> {
    log.try_append(
        EventKind::ToolCall,
        Outcome::Ok,
        agent,
        serde_json::json!({}),
    )
}

#[test]
fn a_partly_written_line_is_cut_off_so_the_next_event_is_readable() {
    let (log, written) = short_log(10, true);
    assert!(append(&log, "lost").is_err());
    assert!(!log.healthy());
    assert!(
        written.lock().unwrap().is_empty(),
        "the partial line is gone"
    );

    log.writer.lock().unwrap().file = short_sink(&written, usize::MAX, true);
    append(&log, "kept").unwrap();
    assert!(log.healthy());
    let lines = lines(&written);
    assert_eq!(lines.len(), 1);
    let event: Event = serde_json::from_slice(&lines[0]).unwrap();
    assert_eq!((event.seq, event.agent.as_str()), (0, "kept"));
    assert_eq!(event.prev_hash.as_deref(), Some(GENESIS_HASH));
}

#[test]
fn a_partial_line_that_cannot_be_cut_off_is_ended_before_the_next_event() {
    let (log, written) = short_log(10, false);
    assert!(append(&log, "lost").is_err());
    log.writer.lock().unwrap().file = short_sink(&written, usize::MAX, false);
    append(&log, "a").unwrap();
    append(&log, "b").unwrap();

    let lines = lines(&written);
    assert_eq!(lines.len(), 3);
    assert!(serde_json::from_slice::<Event>(&lines[0]).is_err());
    let a: Event = serde_json::from_slice(&lines[1]).unwrap();
    let b: Event = serde_json::from_slice(&lines[2]).unwrap();
    assert_eq!((a.agent.as_str(), b.agent.as_str()), ("a", "b"));
    assert_eq!(b.prev_hash, Some(sha256_hex(&lines[1])));
}
