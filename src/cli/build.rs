use clap::Args;
use qontain::runtime::image::ImageBuilder;
use qontain::spec::AgentSpec;

#[derive(Args)]
pub struct BuildArgs {
    /// Path to the Qontainfile (default: ./Qontainfile.yaml)
    #[arg(short, long, default_value = "Qontainfile.yaml")]
    pub file: String,

    /// Tag for the built image
    #[arg(short, long)]
    pub tag: Option<String>,

    /// Don't use cache when building
    #[arg(long, default_value_t = false)]
    pub no_cache: bool,
}

pub async fn execute(args: BuildArgs) -> anyhow::Result<()> {
    tracing::info!(file = %args.file, "Building agent image");

    let spec = AgentSpec::from_file(&args.file)?;
    let tag = args
        .tag
        .unwrap_or_else(|| format!("{}:{}", spec.name, spec.version));

    println!("Building agent image: {}", tag);
    println!("  Agent: {}", spec.name);
    println!("  Model: {}", spec.model);
    println!("  Tools: {:?}", spec.tools);
    println!("  Ports: {:?}", spec.ports);

    // Pull the base now so a bad base image fails the build, not the run.
    ImageBuilder::new()?
        .build(&spec, &tag, args.no_cache)
        .await?;

    let file = std::fs::canonicalize(&args.file)?;
    let context = file
        .parent()
        .ok_or_else(|| anyhow::anyhow!("{} has no parent directory", file.display()))?;
    let digest = qontain::runtime::image::agent_image_store()?.build(
        &tag,
        &serde_json::to_vec(&spec)?,
        context,
    )?;

    println!("\nSuccessfully built image: {} ({})", tag, digest);
    Ok(())
}
