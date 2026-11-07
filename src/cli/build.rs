use clap::Args;
use qontain::runtime::image::ImageBuilder;
use qontain::spec::AgentSpec;
use qontain::spec::agent::looks_like_secret;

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
    qontain_oci::ImageReference::parse(&tag).map_err(|e| anyhow::anyhow!("tag {tag}: {e}"))?;
    let image_spec = image_spec(&spec)?;

    println!("Building agent image: {}", tag);
    println!("  Agent: {}", spec.name);
    println!("  Model: {}", spec.model);
    println!("  Tools: {:?}", spec.tools);
    println!("  Ports: {:?}", spec.port_args());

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
        &serde_json::to_vec(&image_spec)?,
        context,
    )?;

    println!("\nSuccessfully built image: {} ({})", tag, digest);
    Ok(())
}

/// The spec stored in the image. Images are shareable (`qontain push`) and
/// whoever runs one does not choose what is in it, so it carries no host
/// mounts, direct firewall openings or credentials: secret-looking env is
/// refused, and host mounts and direct openings are left out with a
/// warning (they apply only to `qontain run --file` and compose).
fn image_spec(spec: &AgentSpec) -> anyhow::Result<AgentSpec> {
    let mut secrets: Vec<&str> = spec
        .env
        .keys()
        .filter(|k| looks_like_secret(k))
        .map(String::as_str)
        .collect();
    if !secrets.is_empty() {
        secrets.sort_unstable();
        anyhow::bail!(
            "env {} looks like a secret and would be stored in the image; pass it at run time \
             with `qontain run -e` or in the compose file's env instead",
            secrets.join(", ")
        );
    }
    let mut image_spec = spec.clone();
    for removed in image_spec.strip_host_access() {
        eprintln!(
            "warning: {removed} is not stored in the image; mount or open it when running \
             (`qontain run -v`, or in a compose file)"
        );
    }
    Ok(image_spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(tail: &str) -> AgentSpec {
        AgentSpec::parse(&format!(
            "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\nentrypoint: run.sh\n{tail}"
        ))
        .unwrap()
    }

    #[test]
    fn images_carry_no_host_mounts_or_direct_openings() {
        let built = image_spec(&spec(
            "volumes: [\"/home:/home\"]\npermissions:\n  network:\n    direct: [10.0.0.1]\n    outbound: [api.anthropic.com]\nenv:\n  MODE: x\n",
        ))
        .unwrap();
        assert!(built.volumes.is_empty());
        assert!(built.permissions.network.direct.is_empty());
        assert_eq!(built.permissions.network.outbound, ["api.anthropic.com"]);
        assert_eq!(built.env["MODE"], "x");
    }

    #[test]
    fn secret_looking_env_is_refused() {
        let err = image_spec(&spec("env:\n  OPENAI_API_KEY: sk-x\n  MAX_TOKENS: \"5\"\n"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("OPENAI_API_KEY"), "{err}");
        assert!(!err.contains("MAX_TOKENS"), "{err}");
    }
}
