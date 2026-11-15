//! What the broker logs, captured for tests that check a log line.
//!
//! Declared from a test file as `mod common { pub mod logs; }`. One global
//! subscriber logs qontain's events at every level, each to the capture of
//! the thread that logged it, so a test that captures runs on a
//! `current_thread` runtime (`#[tokio::test]`'s default): the broker's tasks
//! then log on the test's thread.
//!
//! A subscriber set per test with `set_default` is not enough: while tests
//! run in parallel, a callsite another thread registers at the same time can
//! leave the global level filter off, and then nothing is logged at all.
#![allow(dead_code)]

use std::cell::RefCell;
use std::sync::{Arc, Mutex, Once};
use tracing_subscriber::layer::SubscriberExt;

/// The crate whose logs are captured.
const CAPTURED_TARGET: &str = "qontain";

/// Everything logged on one thread while it captured.
#[derive(Clone, Default)]
pub struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl CapturedLogs {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    /// The lines logged so far that contain `needle`.
    pub fn lines_with(&self, needle: &str) -> Vec<String> {
        self.text()
            .lines()
            .filter(|line| line.contains(needle))
            .map(String::from)
            .collect()
    }
}

thread_local! {
    static CAPTURE: RefCell<Option<CapturedLogs>> = const { RefCell::new(None) };
}

/// Writes to the capture of the thread it was made on, if any.
struct ThreadCapture(Option<CapturedLogs>);

impl std::io::Write for ThreadCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(logs) = &self.0 {
            logs.0.lock().unwrap().extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ThreadCaptures;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ThreadCaptures {
    type Writer = ThreadCapture;

    fn make_writer(&'a self) -> Self::Writer {
        ThreadCapture(CAPTURE.with(|c| c.borrow().clone()))
    }
}

/// Stops the capture when dropped.
pub struct Capturing;

impl Drop for Capturing {
    fn drop(&mut self) {
        CAPTURE.with(|c| c.borrow_mut().take());
    }
}

/// Capture what this thread logs until the guard is dropped.
pub fn capture() -> (CapturedLogs, Capturing) {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(ThreadCaptures);
        let subscriber =
            tracing_subscriber::registry()
                .with(layer)
                .with(tracing_subscriber::filter::filter_fn(|meta| {
                    meta.target().starts_with(CAPTURED_TARGET)
                }));
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other global subscriber in this test binary");
    });
    let logs = CapturedLogs::default();
    CAPTURE.with(|c| *c.borrow_mut() = Some(logs.clone()));
    (logs, Capturing)
}
