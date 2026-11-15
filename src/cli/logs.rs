use super::text::sanitize;
use clap::Args;
use qontain::spec::AgentName;
use qontain::state::StateStore;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Duration;

/// How far back from the end of a log its last lines are looked for.
const MAX_TAIL_BYTES: u64 = 64 << 20;

/// How often `--follow` checks the log for new output.
const FOLLOW_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Args)]
pub struct LogsArgs {
    /// Agent name or ID
    pub agent: String,

    /// Keep printing output as it is written (Ctrl+C to stop)
    #[arg(long, default_value_t = false)]
    pub follow: bool,

    /// Number of lines to show from the end
    #[arg(long, default_value_t = 100)]
    pub tail: usize,
}

pub async fn execute(args: LogsArgs) -> anyhow::Result<()> {
    let state = StateStore::new()?;
    let registered = state.get_agent(&args.agent)?;
    let name = match &registered {
        Some(agent) => AgentName::parse(&agent.name)?,
        None => AgentName::parse(&args.agent)?,
    };
    let path = qontain::runtime::logs::log_dir()?.join(format!("run-{name}.log"));

    if !path.exists() {
        if registered.as_ref().is_some_and(|a| a.isolation == "docker") {
            if args.follow {
                anyhow::bail!(
                    "--follow is not supported for docker agents; use `docker logs -f {name}`"
                );
            }
            let lines = super::runtime()
                .await?
                .container_logs(name.as_str(), args.tail)
                .await?;
            let mut out = std::io::stdout().lock();
            for line in lines {
                writeln!(out, "{}", sanitize(line.trim_end_matches(['\r', '\n'])))?;
            }
            return Ok(());
        }
        anyhow::bail!(
            "no logs for {name}: only detached agents (`qontain run -d`) keep a log, at {}; \
             foreground agents write to their terminal and compose agents to the supervisor log",
            path.display()
        );
    }

    if !args.follow {
        let lines = qontain::tail::last_lines(&path, args.tail, MAX_TAIL_BYTES)?;
        return print_lines(&lines);
    }
    // Follow from where the tail was read, not from wherever the file has
    // grown to by then, so no line appended in between is lost.
    let (lines, end) = qontain::tail::last_lines_and_end(&path, args.tail, MAX_TAIL_BYTES)?;
    print_lines(&lines)?;
    follow(&path, end).await
}

fn print_lines(lines: &[String]) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    for line in lines {
        writeln!(out, "{}", sanitize(line))?;
    }
    out.flush()?;
    Ok(())
}

/// Print what is appended to `path` until Ctrl+C. Starts over if the file
/// is truncated (a new run under the same name).
async fn follow(path: &Path, mut offset: u64) -> anyhow::Result<()> {
    let mut pending = Vec::new();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = tokio::time::sleep(FOLLOW_INTERVAL) => {}
        }
        let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if len < offset {
            offset = 0;
            pending.clear();
        }
        if len == offset {
            continue;
        }
        let mut file = std::fs::File::open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut chunk = Vec::new();
        file.take(len - offset).read_to_end(&mut chunk)?;
        offset += chunk.len() as u64;
        pending.extend_from_slice(&chunk);
        let mut out = std::io::stdout().lock();
        while let Some(end) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line[..line.len() - 1]);
            writeln!(out, "{}", sanitize(&line))?;
        }
        out.flush()?;
    }
}
