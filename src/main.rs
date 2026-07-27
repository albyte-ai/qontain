mod cli;

use clap::Parser;
use cli::Cli;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_logging();

    let cli = Cli::parse();
    cli::execute(cli).await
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
