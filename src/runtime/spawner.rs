//! Runs process-creating work (fork, exec, the setup that surrounds them)
//! off the async workers, on one thread that lives as long as the process.
//!
//! `spawn_blocking` is not enough: sandboxes and VMMs set
//! `PR_SET_PDEATHSIG`, which fires when the *thread* that forked them exits,
//! and tokio retires idle blocking-pool threads after a few seconds. Forking
//! there would kill the agent shortly after it started.

#![cfg_attr(not(any(native_sandbox, krun_any)), allow(dead_code))]

use anyhow::Result;
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};

type Job = Box<dyn FnOnce() + Send>;

const THREAD_NAME: &str = "qontain-spawner";

/// The spawner thread's queue, started on first use.
fn spawner() -> Result<&'static Mutex<mpsc::Sender<Job>>> {
    static SPAWNER: OnceLock<std::io::Result<Mutex<mpsc::Sender<Job>>>> = OnceLock::new();
    SPAWNER
        .get_or_init(|| {
            let (tx, rx) = mpsc::channel::<Job>();
            std::thread::Builder::new()
                .name(THREAD_NAME.into())
                .spawn(move || {
                    for job in rx {
                        job();
                    }
                })
                .map(|_| Mutex::new(tx))
        })
        .as_ref()
        .map_err(|e| anyhow::anyhow!("cannot start the {THREAD_NAME} thread: {e}"))
}

/// Run `f` on the spawner thread and await its result.
pub(crate) async fn on_spawner<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    let job: Job = Box::new(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let _ = tx.send(result);
    });
    spawner()?
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .send(job)
        .map_err(|_| anyhow::anyhow!("the qontain spawner thread is gone"))?;
    match rx.await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(panic)) => std::panic::resume_unwind(panic),
        Err(_) => anyhow::bail!("the qontain spawner thread dropped a job"),
    }
}

#[cfg(test)]
mod tests;
