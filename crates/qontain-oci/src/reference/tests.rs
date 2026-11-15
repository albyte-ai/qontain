use super::*;
use crate::error::OciError;
use rstest::rstest;

fn digest() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn parse(image: &str) -> ImageReference {
    ImageReference::parse(image).unwrap()
}

#[rstest]
#[case::bare("alpine")]
#[case::tagged("alpine:latest")]
#[case::library("library/alpine")]
#[case::docker_io("docker.io/alpine")]
#[case::docker_io_library("docker.io/library/alpine:latest")]
#[case::index_docker_io("index.docker.io/library/alpine")]
#[case::registry_1("registry-1.docker.io/library/alpine:latest")]
fn docker_hub_spellings_are_one_image(#[case] image: &str) {
    assert_eq!(
        parse(image).canonical(),
        "registry-1.docker.io/library/alpine:latest"
    );
}

#[rstest]
#[case::hub_namespace("nvidia/cuda:12.0", DOCKER_HUB, "nvidia/cuda", Some("12.0"))]
#[case::other_registry("ghcr.io/owner/repo:v1", "ghcr.io", "owner/repo", Some("v1"))]
#[case::registry_port(
    "localhost:5000/team/agent:1.0",
    "localhost:5000",
    "team/agent",
    Some("1.0")
)]
#[case::localhost("localhost/agent", "localhost", "agent", Some("latest"))]
#[case::loopback_ip("127.0.0.1:5000/agent:2", "127.0.0.1:5000", "agent", Some("2"))]
#[case::port_without_slash_is_a_tag(
    "localhost:5000",
    DOCKER_HUB,
    "library/localhost",
    Some("5000")
)]
fn references_split_into_registry_repository_and_tag(
    #[case] image: &str,
    #[case] registry: &str,
    #[case] repository: &str,
    #[case] tag: Option<&str>,
) {
    let reference = parse(image);
    assert_eq!(
        (
            reference.registry.as_str(),
            reference.repository.as_str(),
            reference.tag.as_deref(),
            reference.digest
        ),
        (registry, repository, tag, None)
    );
}

#[test]
fn a_digest_reference_is_fetched_by_digest() {
    let reference = parse(&format!("python@{}", digest()));
    assert_eq!(reference.tag, None);
    assert_eq!(reference.reference(), digest());
    assert_eq!(
        reference.canonical(),
        format!("registry-1.docker.io/library/python@{}", digest())
    );
}

#[test]
fn a_tag_and_digest_reference_keeps_both_and_is_fetched_by_digest() {
    let reference = parse(&format!("ghcr.io/a/b:1.0@{}", digest()));
    assert_eq!(reference.tag.as_deref(), Some("1.0"));
    assert_eq!(reference.reference(), digest());
    assert_eq!(
        reference.canonical(),
        format!("ghcr.io/a/b:1.0@{}", digest())
    );
}

#[test]
fn a_digest_written_as_a_tag_is_a_digest() {
    let reference = parse(&format!("repo:{}", digest()));
    assert_eq!((reference.tag, reference.digest), (None, Some(digest())));
}

#[test]
fn a_reference_with_neither_tag_nor_digest_means_latest() {
    let reference = ImageReference {
        registry: DOCKER_HUB.into(),
        repository: "library/x".into(),
        tag: None,
        digest: None,
    };
    assert_eq!(reference.reference(), "latest");
    assert_eq!(reference.canonical(), "registry-1.docker.io/library/x");
}

#[rstest]
#[case::localhost_port("localhost:5000/a", "http")]
#[case::localhost("localhost/a", "http")]
#[case::loopback_ip("127.0.0.1:5000/a", "http")]
#[case::other_loopback_ip("127.1.2.3/a", "http")]
#[case::hub("team/agent:1", "https")]
#[case::dns_name_like_an_ip("127.example.com/a", "https")]
#[case::localhost_lookalike("localhost.example.com/a", "https")]
fn only_registries_on_this_machine_use_plain_http(#[case] image: &str, #[case] scheme: &str) {
    let reference = parse(image);
    assert_eq!(reference.scheme(), scheme);
    assert_eq!(reference.is_loopback(), scheme == "http");
}

#[test]
fn urls_name_the_registry_api_paths() {
    let reference = parse("python:3.12");
    let base = "https://registry-1.docker.io/v2/library/python";
    assert_eq!(reference.api_base(), base);
    assert_eq!(reference.manifest_url(), format!("{base}/manifests/3.12"));
    assert_eq!(
        reference.manifest_url_for(&digest()),
        format!("{base}/manifests/{}", digest())
    );
    assert_eq!(
        reference.blob_url("sha256:abc"),
        format!("{base}/blobs/sha256:abc")
    );
}

#[rstest]
#[case::empty("", "Invalid repository")]
#[case::blank("  ", "Invalid character in repository")]
#[case::traversal("x/../../../secret", "Invalid repository segment")]
#[case::dot_segment("x/./y", "Invalid repository segment")]
#[case::empty_segment("x//y", "Invalid repository segment")]
#[case::tag_with_path("app:tag/../../etc", "Invalid repository segment")]
#[case::query("img:latest ?a=b", "Invalid tag")]
#[case::fragment("evil.com/repo:tag#frag", "Invalid tag")]
#[case::empty_tag("lib/name:", "Invalid tag")]
#[case::tag_starting_with_a_dot("lib/name:.x", "Invalid tag")]
#[case::tag_too_long(&format!("lib/name:{}", "t".repeat(129)), "Invalid tag")]
#[case::uppercase_repository("UPPER/Case:Tag", "Invalid character in repository")]
#[case::header_injection("reg.io/r:t\nHost: x", "Invalid tag")]
#[case::repository_too_long(&format!("x/{}", "r".repeat(255)), "Invalid repository")]
#[case::registry_dotdot("a..b/x", "Invalid registry host")]
#[case::registry_character("reg_istry.io/x", "Invalid registry host")]
#[case::registry_too_long(&format!("{}.io/x", "r".repeat(253)), "Invalid registry host")]
#[case::bad_digest("python@sha256:short", "Invalid digest")]
#[case::two_digests(&format!("repo:{d}@{d}", d = digest()), "Invalid image reference")]
#[case::bad_legacy_digest("repo:sha256:short", "Invalid digest")]
fn malformed_references_are_invalid(#[case] image: &str, #[case] reason: &str) {
    let err = ImageReference::parse(image).unwrap_err();
    assert!(matches!(OciError::find(&err), Some(OciError::Invalid(_))));
    assert!(err.to_string().starts_with(reason), "{image:?}: {err}");
}

#[rstest]
#[case::longest_tag(&format!("x:{}", "t".repeat(128)))]
#[case::underscore_first("x:_t")]
#[case::longest_repository(&format!("ghcr.io/{}", "r".repeat(255)))]
#[case::longest_registry(&format!("{}.io/x", "r".repeat(252)))]
fn references_at_the_limits_are_valid(#[case] image: &str) {
    assert!(ImageReference::parse(image).is_ok(), "{image}");
}

#[rstest]
#[case::hub_alias("docker.io", DOCKER_HUB)]
#[case::index_alias("index.docker.io", DOCKER_HUB)]
#[case::other("ghcr.io", "ghcr.io")]
fn registry_aliases_normalize(#[case] registry: &str, #[case] normalized: &str) {
    assert_eq!(normalize_registry(registry), normalized);
}

#[rstest]
#[case::empty_registry(validate_registry(""))]
#[case::empty_repository(validate_repository(""))]
#[case::empty_tag(validate_tag(""))]
fn empty_parts_are_invalid(#[case] result: Result<()>) {
    assert!(result.is_err());
}

#[test]
fn repositories_may_use_digits_dots_underscores_and_dashes() {
    assert_eq!(
        parse("ghcr.io/team-1/agent_v2.0").repository,
        "team-1/agent_v2.0"
    );
}
