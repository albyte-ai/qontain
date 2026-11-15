use super::*;
use nix::sys::signal::{Signal, raise};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(5);

/// Once registered, a stop signal is a value to wait for instead of the
/// end of the process: this test binary lives on to see it. One test, so
/// no other is waiting for a signal meanwhile.
#[tokio::test]
async fn stop_signals_are_received_by_name() {
    let mut signals = StopSignals::register().unwrap();
    for (signal, name) in [(Signal::SIGINT, "SIGINT"), (Signal::SIGTERM, "SIGTERM")] {
        raise(signal).unwrap();
        let received = tokio::time::timeout(DEADLINE, signals.recv())
            .await
            .expect("the signal never arrived");
        assert_eq!(received, name);
    }
}
