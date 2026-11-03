mod cli;

use clap::Parser;
use cli::Cli;
use tracing_subscriber::EnvFilter;

fn main() -> anyhow::Result<()> {
    init_logging();

    // The per-agent VMM must run outside the tokio runtime: libkrun takes
    // over the process and never returns on success.
    #[cfg(feature = "krun")]
    if std::env::args().nth(1).as_deref() == Some(qontain::runtime::microvm::EXEC_SUBCOMMAND) {
        return qontain::runtime::microvm::exec_from_env();
    }

    let cli = Cli::parse();
    tokio::runtime::Runtime::new()?.block_on(cli::execute(cli))
}

/// Initialize logging. Set `QONTAIN_LOG_FORMAT=json` for structured JSON
/// logs (for log aggregation on EC2/ECS/k8s); anything else (or unset) uses
/// the human-readable format. Levels via `RUST_LOG` as usual.
fn init_logging() {
    let filter = EnvFilter::from_default_env();
    let json = std::env::var("QONTAIN_LOG_FORMAT").is_ok_and(|v| v.eq_ignore_ascii_case("json"));

    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .with_current_span(true)
            .with_span_list(false)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}
