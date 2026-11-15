use clap::Args;
use qontain::runtime::image::agent_image_store;
use qontain_oci::ImageReference;
use qontain_oci::distribution::Credentials;

#[derive(Args)]
pub struct PushArgs {
    /// Local image to push (name:tag)
    pub image: String,
    /// Destination (registry/repository:tag); defaults to IMAGE
    pub destination: Option<String>,
}

#[derive(Args)]
pub struct PullArgs {
    /// Image to fetch (registry/repository:tag)
    pub image: String,
}

fn credentials(reference: &str) -> anyhow::Result<Option<Credentials>> {
    Ok(Credentials::for_registry(
        &ImageReference::parse(reference)?.registry,
    ))
}

pub async fn push(args: PushArgs) -> anyhow::Result<()> {
    let destination = args.destination.as_deref().unwrap_or(&args.image);
    let digest = agent_image_store()?
        .push(&args.image, destination, credentials(destination)?)
        .await?;
    println!("Pushed {} to {} ({})", args.image, destination, digest);
    Ok(())
}

pub async fn pull(args: PullArgs) -> anyhow::Result<()> {
    let digest = agent_image_store()?
        .pull(&args.image, credentials(&args.image)?)
        .await?;
    println!("Pulled {} ({})", args.image, digest);
    Ok(())
}

#[derive(Args)]
pub struct ImagesArgs {
    /// Output as JSON
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub fn images(args: ImagesArgs) -> anyhow::Result<()> {
    let images = agent_image_store()?.list()?;
    if args.json {
        let images: Vec<_> = images
            .iter()
            .map(|(reference, digest)| serde_json::json!({ "reference": reference, "digest": digest }))
            .collect();
        println!("{}", serde_json::to_string_pretty(&images)?);
        return Ok(());
    }
    println!("{:<60} DIGEST", "IMAGE");
    for (reference, digest) in images {
        println!(
            "{:<60} {}",
            reference,
            super::text::short_id(digest.trim_start_matches("sha256:"))
        );
    }
    Ok(())
}
