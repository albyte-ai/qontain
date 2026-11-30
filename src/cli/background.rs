//! Background qontain processes: detached `run` agents and compose
//! supervisors. Both are started the same way and both must be seen to
//! come up before the foreground command reports success.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Lines of the background process's log shown when it fails to start.
const LOG_TAIL_LINES: usize = 40;

/// Lines at the end of a log searched by [`log_contains`].
const LOG_SEARCH_LINES: usize = 500;

/// How far back from the end of a log its last lines are looked for.
const LOG_TAIL_BYTES: u64 = 1 << 20;

/// The line that starts a backtrace in an anyhow error or a panic.
const BACKTRACE_HEADER: &str = "stack backtrace:";

/// How often a starting process is checked for readiness.
const READY_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Start `qontain <args>` in its own process group, so Ctrl+C in this
/// terminal does not reach it, with stdout and stderr written to `log`
/// (truncated first).
pub fn spawn(args: &[OsString], log: &Path) -> anyhow::Result<Child> {
    use std::os::unix::process::CommandExt;
    let file = std::fs::File::create(log)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", log.display()))?;
    let exe = std::env::current_exe()
        .map_err(|e| anyhow::anyhow!("cannot find the qontain executable: {e}"))?;
    Command::new(&exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file)
        .process_group(0)
        .spawn()
        .map_err(|e| anyhow::anyhow!("cannot start {}: {e}", exe.display()))
}

/// Poll until `ready` returns what the process was waited for. Fails with
/// the end of the log if the process exits first, or after `timeout`.
pub async fn wait_until_ready<T>(
    child: &mut Child,
    log: &Path,
    timeout: Duration,
    what: &str,
    mut ready: impl FnMut() -> anyhow::Result<Option<T>>,
) -> anyhow::Result<T> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(ready) = ready()? {
            return Ok(ready);
        }
        if let Some(status) = child.try_wait()? {
            if let Some(ready) = ready()? {
                return Ok(ready);
            }
            anyhow::bail!(
                "{what} exited during startup ({status}); last lines of {}:\n{}",
                log.display(),
                log_tail(log)
            );
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "{what} did not start within {}s (pid {} is still running); see {}",
                timeout.as_secs(),
                child.id(),
                log.display()
            );
        }
        tokio::time::sleep(READY_POLL_INTERVAL).await;
    }
}

/// The last lines of `log` before any trailing backtrace: with
/// `RUST_BACKTRACE` set, the error that ended the process is followed by
/// more frames than the tail holds, and the log keeps them.
fn log_tail(log: &Path) -> String {
    let Ok(lines) = qontain::tail::last_lines(log, LOG_SEARCH_LINES, LOG_TAIL_BYTES) else {
        return String::new();
    };
    let end = lines
        .iter()
        .rposition(|l| l.trim().eq_ignore_ascii_case(BACKTRACE_HEADER))
        .unwrap_or(lines.len());
    lines[end.saturating_sub(LOG_TAIL_LINES)..end]
        .iter()
        .map(|l| super::text::sanitize(l).into_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether `log` contains `needle` near its end.
pub fn log_contains(log: &Path, needle: &str) -> bool {
    qontain::tail::last_lines(log, LOG_SEARCH_LINES, LOG_TAIL_BYTES)
        .is_ok_and(|lines| lines.iter().any(|l| l.contains(needle)))
}

#[cfg(test)]
mod tests;
