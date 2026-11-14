//! Background qontain processes: detached `run` agents and compose
//! supervisors. Both are started the same way and both must be seen to
//! come up before the foreground command reports success.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Lines of the background process's log shown when it fails to start.
const LOG_TAIL_LINES: usize = 40;

/// Start `qontain <args>` in its own process group, so Ctrl+C in this
/// terminal does not reach it, with stdout and stderr written to `log`
/// (truncated first).
pub fn spawn(args: &[OsString], log: &Path) -> anyhow::Result<Child> {
    use std::os::unix::process::CommandExt;
    let file = std::fs::File::create(log)?;
    Ok(Command::new(std::env::current_exe()?)
        .args(args)
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file)
        .process_group(0)
        .spawn()?)
}

/// Poll until `ready` holds. Fails with the end of the log if the process
/// exits first, or after `timeout`.
pub async fn wait_until_ready(
    child: &mut Child,
    log: &Path,
    timeout: Duration,
    what: &str,
    mut ready: impl FnMut() -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if ready()? {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            if ready()? {
                return Ok(());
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
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn log_tail(log: &Path) -> String {
    qontain::tail::last_lines(log, LOG_TAIL_LINES, 1 << 20)
        .map(|lines| {
            lines
                .iter()
                .map(|l| super::text::sanitize(l).into_owned())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// Whether `log` contains `needle` near its end.
pub fn log_contains(log: &Path, needle: &str) -> bool {
    qontain::tail::last_lines(log, 500, 1 << 20)
        .is_ok_and(|lines| lines.iter().any(|l| l.contains(needle)))
}

/// FNV-1a: a hash that, unlike `DefaultHasher`, is the same in every build,
/// for file names derived from paths.
pub fn stable_hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests;
