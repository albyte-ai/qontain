use super::*;

fn parts(image: &str) -> (String, String, Option<String>, Option<String>) {
    let r = ImageReference::parse(image).unwrap();
    (r.registry, r.repository, r.tag, r.digest)
}

#[test]
fn docker_hub_names_normalize() {
    for image in [
        "alpine",
        "alpine:latest",
        "library/alpine",
        "docker.io/alpine",
        "docker.io/library/alpine:latest",
        "index.docker.io/library/alpine",
        "registry-1.docker.io/library/alpine:latest",
    ] {
        assert_eq!(
            ImageReference::parse(image).unwrap().canonical(),
            "registry-1.docker.io/library/alpine:latest",
            "{image}"
        );
    }
    assert_eq!(
        parts("nvidia/cuda:12.0"),
        (
            DOCKER_HUB.into(),
            "nvidia/cuda".into(),
            Some("12.0".into()),
            None
        )
    );
    assert_eq!(
        parts("ghcr.io/owner/repo:v1"),
        (
            "ghcr.io".into(),
            "owner/repo".into(),
            Some("v1".into()),
            None
        )
    );
}

#[test]
fn digest_references() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let by_digest = ImageReference::parse(&format!("python@{digest}")).unwrap();
    assert_eq!(by_digest.tag, None);
    assert_eq!(by_digest.reference(), digest);
    assert_eq!(
        by_digest.canonical(),
        format!("registry-1.docker.io/library/python@{digest}")
    );
    let both = ImageReference::parse(&format!("ghcr.io/a/b:1.0@{digest}")).unwrap();
    assert_eq!(
        (both.tag.as_deref(), both.reference()),
        (Some("1.0"), digest.as_str())
    );
    let legacy = ImageReference::parse(&format!("repo:{digest}")).unwrap();
    assert_eq!(legacy.digest.as_deref(), Some(digest.as_str()));
    assert!(ImageReference::parse("python@sha256:short").is_err());
    assert!(ImageReference::parse(&format!("repo:{digest}@{digest}")).is_err());
}

#[test]
fn local_registries_use_http() {
    for (input, registry, repository) in [
        (
            "localhost:5000/team/agent:1.0",
            "localhost:5000",
            "team/agent",
        ),
        ("localhost/agent", "localhost", "agent"),
        ("127.0.0.1:5000/agent:2", "127.0.0.1:5000", "agent"),
    ] {
        let img = ImageReference::parse(input).unwrap();
        assert_eq!(
            (img.registry.as_str(), img.repository.as_str()),
            (registry, repository)
        );
        assert_eq!(img.scheme(), "http");
    }
    assert_eq!(
        ImageReference::parse("team/agent:1").unwrap().scheme(),
        "https"
    );
    assert_eq!(
        ImageReference::parse("127.example.com/agent")
            .unwrap()
            .scheme(),
        "https"
    );
}

#[test]
fn urls() {
    let img = ImageReference::parse("python:3.12").unwrap();
    assert_eq!(
        img.manifest_url(),
        "https://registry-1.docker.io/v2/library/python/manifests/3.12"
    );
    assert_eq!(
        img.blob_url("sha256:abc123"),
        "https://registry-1.docker.io/v2/library/python/blobs/sha256:abc123"
    );
}

#[test]
fn parse_rejects_url_injection_and_traversal() {
    for bad in [
        "",
        "  ",
        "x/../../../secret",
        "app:tag/../../etc",
        "img:latest ?a=b",
        "evil.com/repo:tag#frag",
        "lib/name:",
        "UPPER/Case:Tag",
        "reg.io/r:t\nHost: x",
    ] {
        assert!(ImageReference::parse(bad).is_err(), "{bad:?}");
    }
}
