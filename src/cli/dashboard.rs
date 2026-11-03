use clap::Args;

#[derive(Args)]
pub struct DashboardArgs {
    /// Loopback address to bind; non-loopback addresses are refused
    #[arg(long, default_value = "127.0.0.1")]
    pub bind: std::net::IpAddr,

    /// Port to listen on
    #[arg(short, long, default_value_t = 7300)]
    pub port: u16,
}

pub async fn execute(args: DashboardArgs) -> anyhow::Result<()> {
    qontain::dashboard::serve(std::net::SocketAddr::new(args.bind, args.port)).await
}
