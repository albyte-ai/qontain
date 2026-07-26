use clap::Args;
use qontain::runtime::container::{Runtime, StartConfig};
use qontain::spec::AgentSpec;

#[derive(Args)]
pub struct RunArgs {
    /// Agent image to run (name:tag or image ID)
    pub image: String,

    /// Name for this agent instance
    #[arg(short, long)]
    pub name: Option<String>,

    /// Port mappings (host:container)
    #[arg(short, long)]
    pub port: Vec<String>,

    /// Environment variables
    #[arg(short, long)]
    pub env: Vec<String>,

    /// Token budget limit
    #[arg(long)]
    pub budget_tokens: Option<u64>,

    /// Cost budget limit (USD)
    #[arg(long)]
    pub budget_cost: Option<f64>,

    /// Network to connect to
    #[arg(long)]
    pub network: Option<String>,

    /// Run in detached mode
    #[arg(short, long, default_value_t = false)]
    pub detach: bool,

    /// Override Qontainfile path (run from source instead of image)
    #[arg(short, long)]
    pub file: Option<String>,
}

pub async fn execute(args: RunArgs, runtime: &dyn Runtime) -> anyhow::Result<()> {
    let spec = if let Some(file) = &args.file {
        AgentSpec::from_file(file)?
    } else {
        AgentSpec::from_image(&args.image)?
    };

    let instance_name = args
        .name
        .unwrap_or_else(|| format!("{}-{}", spec.name, &uuid::Uuid::new_v4().to_string()[..8]));

    println!("Starting agent: {}", instance_name);
    println!("  Image: {}", args.image);
    println!("  Ports: {:?}", args.port);

    let config = StartConfig {
        name: instance_name.clone(),
        ports: args.port,
        env: args.env,
        network: args.network,
        detach: args.detach,
        broker_port: None,
    };

    let container_id = runtime.start_agent(&spec, &config).await?;

    let short_id = &container_id[..container_id.len().min(12)];
    if config.detach {
        println!("Agent started in background: {}", short_id);
    } else {
        println!("Agent running: {}", short_id);
        runtime.attach(&container_id).await?;
    }

    Ok(())
}
