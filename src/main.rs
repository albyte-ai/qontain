mod cli;

use clap::Parser;
use cli::Cli;
use tracing_subscriber::EnvFilter;

fn main() -> anyhow::Result<()> {
    init_logging();

    // The per-agent VMM must run outside the tokio runtime: libkrun takes
    // over the process and never returns on success.
    #[cfg(krun_any)]
    if std::env::args().nth(1).as_deref() == Some(qontain::runtime::microvm::EXEC_SUBCOMMAND) {
        return qontain::runtime::microvm::exec_from_env();
    }

    let cli = Cli::parse();
    tokio::runtime::Runtime::new()?.block_on(cli::execute(cli))
}

/// Initialize logging to stderr, so `--json` output on stdout stays
/// parseable. Warnings are shown by default: they include security-relevant
/// ones such as an isolation downgrade. `RUST_LOG` overrides the level; set
/// `QONTAIN_LOG_FORMAT=json` for structured JSON logs (for log aggregation
/// on EC2/ECS/k8s).
fn init_logging() {
    let filter = EnvFilter::builder()
        .with_default_directive(tracing::level_filters::LevelFilter::WARN.into())
        .from_env_lossy();
    let json = std::env::var("QONTAIN_LOG_FORMAT").is_ok_and(|v| v.eq_ignore_ascii_case("json"));

    let logs = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr);
    if json {
        logs.json()
            .with_current_span(true)
            .with_span_list(false)
            .init();
    } else {
        logs.init();
    }
}
