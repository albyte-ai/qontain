use super::*;

fn digest(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn platform(arch: &str, variant: Option<&str>) -> Platform {
    Platform {
        os: "linux".into(),
        architecture: arch.into(),
        variant: variant.map(str::to_string),
    }
}

#[test]
fn rust_architectures_map_to_oci_names() {
    for (rust, little, oci) in [
        ("x86_64", true, "amd64"),
        ("x86", true, "386"),
        ("aarch64", true, "arm64"),
        ("powerpc64", true, "ppc64le"),
        ("powerpc64", false, "ppc64"),
        ("riscv64", true, "riscv64"),
        ("s390x", false, "s390x"),
        ("loongarch64", true, "loong64"),
    ] {
        assert_eq!(oci_architecture(rust, little), oci, "{rust}");
    }
}

#[test]
fn selects_the_host_platform_and_variant() {
    let index: ImageIndex = serde_json::from_value(serde_json::json!({"manifests": [
        {"mediaType": OCI_MANIFEST, "digest": digest('0'), "size": 1},
        {"mediaType": OCI_MANIFEST, "digest": digest('1'), "size": 1,
         "platform": {"os": "unknown", "architecture": "unknown"}},
        {"mediaType": OCI_MANIFEST, "digest": digest('2'), "size": 1,
         "platform": {"os": "linux", "architecture": "arm", "variant": "v6"}},
        {"mediaType": OCI_MANIFEST, "digest": digest('3'), "size": 1,
         "platform": {"os": "linux", "architecture": "arm", "variant": "v7"}},
        {"mediaType": OCI_MANIFEST, "digest": digest('4'), "size": 1,
         "platform": {"os": "linux", "architecture": "arm64"}},
        {"mediaType": OCI_MANIFEST, "digest": digest('5'), "size": 1,
         "platform": {"os": "linux", "architecture": "amd64"}},
    ]}))
    .unwrap();
    let pick = |host: Platform| select_platform(&index, &host).map(|d| d.digest.clone());
    assert_eq!(pick(platform("amd64", None)), Some(digest('5')));
    assert_eq!(pick(platform("arm", Some("v7"))), Some(digest('3')));
    assert_eq!(pick(platform("arm", Some("v6"))), Some(digest('2')));
    assert_eq!(pick(platform("arm64", Some("v8"))), Some(digest('4')));
    assert_eq!(pick(platform("riscv64", None)), None);
}

#[test]
fn config_platform_must_match_the_host() {
    let host = platform("amd64", None);
    let config = |arch: &str| serde_json::json!({"os": "linux", "architecture": arch});
    assert!(check_config_platform(&config("amd64"), &host).is_ok());
    let err = check_config_platform(&config("s390x"), &host).unwrap_err();
    assert!(err.to_string().contains("linux/s390x"), "{err}");
    assert!(check_config_platform(&serde_json::json!({}), &host).is_ok());
    let arm = platform("arm", Some("v6"));
    let v7 = serde_json::json!({"os": "linux", "architecture": "arm", "variant": "v7"});
    assert!(check_config_platform(&v7, &arm).is_err());
}

#[test]
fn manifests_with_bad_digests_or_layer_types_are_rejected() {
    let manifest = |layer_digest: &str, media_type: &str| {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": digest('a'), "size": 1},
            "layers": [{"mediaType": media_type, "digest": layer_digest, "size": 1}],
        }))
        .unwrap()
    };
    let gzip = "application/vnd.oci.image.layer.v1.tar+gzip";
    assert!(parse(&manifest(&digest('b'), gzip)).is_ok());
    assert!(
        parse(&manifest(
            &digest('b'),
            "application/vnd.oci.image.layer.v1.tar+zstd"
        ))
        .is_ok()
    );
    let err = parse(&manifest("sha256:../../../tmp/pwn", gzip))
        .err()
        .unwrap();
    assert!(err.to_string().contains("Invalid digest"), "{err}");
    let err = parse(&manifest(&digest('b'), "application/x-bzip2"))
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("unsupported layer media type"),
        "{err}"
    );
}

#[test]
fn image_env_comes_from_the_config() {
    let config = serde_json::json!({"config": {"Env": ["PATH=/usr/bin", "LANG=C.UTF-8"]}});
    assert_eq!(config_env(&config), ["PATH=/usr/bin", "LANG=C.UTF-8"]);
    assert!(config_env(&serde_json::json!({})).is_empty());
}
