use super::*;
use crate::error::OciError;
use rstest::rstest;
use serde_json::{Value, json};

const GZIP_LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";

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

/// A valid single-layer manifest with `change` applied to it.
fn manifest(change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut manifest = json!({
        "schemaVersion": 2,
        "config": {"mediaType": OCI_CONFIG, "digest": digest('a'), "size": 1},
        "layers": [{"mediaType": GZIP_LAYER, "digest": digest('b'), "size": 1}],
    });
    change(&mut manifest);
    serde_json::to_vec(&manifest).unwrap()
}

fn invalid_reason(raw: &[u8]) -> String {
    let err = parse(raw).err().expect("parsed");
    assert!(
        matches!(OciError::find(&err), Some(OciError::Invalid(_))),
        "{err}"
    );
    err.to_string()
}

#[rstest]
#[case::x86_64("x86_64", true, "amd64")]
#[case::x86("x86", true, "386")]
#[case::aarch64("aarch64", true, "arm64")]
#[case::ppc64le("powerpc64", true, "ppc64le")]
#[case::ppc64("powerpc64", false, "ppc64")]
#[case::loongarch64("loongarch64", true, "loong64")]
#[case::mips64le("mips64", true, "mips64le")]
#[case::mips64("mips64", false, "mips64")]
#[case::same_name("riscv64", true, "riscv64")]
#[case::same_name_big_endian("s390x", false, "s390x")]
fn rust_architectures_map_to_oci_names(
    #[case] rust: &'static str,
    #[case] little_endian: bool,
    #[case] oci: &str,
) {
    assert_eq!(oci_architecture(rust, little_endian), oci);
}

#[rstest]
#[case::arm64("arm64", Some("v8"))]
#[case::arm_without_v7("arm", Some("v6"))]
#[case::amd64("amd64", None)]
fn hosts_report_the_variant_images_name(#[case] architecture: &str, #[case] variant: Option<&str>) {
    assert_eq!(host_variant(architecture), variant);
}

#[test]
fn the_host_platform_is_linux_on_this_architecture() {
    let host = Platform::host();
    assert_eq!(host.os, "linux");
    assert_eq!(
        host.architecture,
        oci_architecture(std::env::consts::ARCH, cfg!(target_endian = "little"))
    );
    assert_eq!(host.variant.as_deref(), host_variant(&host.architecture));
}

#[rstest]
#[case::same(platform("arm", Some("v7")), platform("arm", Some("v7")), true)]
#[case::other_variant(platform("arm", Some("v7")), platform("arm", Some("v6")), false)]
#[case::variant_the_host_lacks(platform("arm", Some("v7")), platform("arm", None), false)]
#[case::no_variant_wanted(platform("arm64", None), platform("arm64", Some("v8")), true)]
#[case::other_architecture(platform("amd64", None), platform("arm64", None), false)]
#[case::other_os(Platform { os: "windows".into(), ..platform("amd64", None) }, platform("amd64", None), false)]
fn an_image_platform_runs_on_a_host_with_its_os_architecture_and_variant(
    #[case] image: Platform,
    #[case] host: Platform,
    #[case] runs: bool,
) {
    assert_eq!(image.runs_on(&host), runs);
}

#[rstest]
#[case::with_variant(platform("arm", Some("v7")), "linux/arm/v7")]
#[case::without_variant(platform("amd64", None), "linux/amd64")]
fn platforms_print_as_os_architecture_variant(#[case] platform: Platform, #[case] shown: &str) {
    assert_eq!(platform.to_string(), shown);
}

fn index() -> ImageIndex {
    serde_json::from_value(json!({"manifests": [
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
    .unwrap()
}

#[rstest]
#[case::amd64(platform("amd64", None), Some('5'))]
#[case::exact_variant_v7(platform("arm", Some("v7")), Some('3'))]
#[case::exact_variant_v6(platform("arm", Some("v6")), Some('2'))]
#[case::entry_without_a_variant(platform("arm64", Some("v8")), Some('4'))]
#[case::no_entry(platform("riscv64", None), None)]
fn the_index_entry_for_the_host_is_selected(
    #[case] host: Platform,
    #[case] expected: Option<char>,
) {
    let index = index();
    let selected = select_platform(&index, &host).map(|d| d.digest.clone());
    assert_eq!(selected, expected.map(digest));
}

#[rstest]
#[case::same(json!({"os": "linux", "architecture": "amd64"}), true)]
#[case::other_architecture(json!({"os": "linux", "architecture": "s390x"}), false)]
#[case::undeclared(json!({}), true)]
#[case::architecture_only(json!({"architecture": "s390x"}), true)]
fn a_config_must_declare_a_platform_the_host_runs(#[case] config: Value, #[case] runs: bool) {
    let result = check_config_platform(&config, &platform("amd64", None));
    assert_eq!(result.is_ok(), runs);
}

#[test]
fn a_config_for_another_platform_names_both() {
    let config = json!({"os": "linux", "architecture": "arm", "variant": "v7"});
    let err = check_config_platform(&config, &platform("arm", Some("v6"))).unwrap_err();
    assert_eq!(
        err.to_string(),
        "image is for linux/arm/v7, this host is linux/arm/v6"
    );
}

#[rstest]
#[case::gzip(GZIP_LAYER)]
#[case::zstd("application/vnd.oci.image.layer.v1.tar+zstd")]
#[case::docker_tar("application/vnd.docker.image.rootfs.diff.tar")]
fn manifests_with_supported_layers_parse(#[case] media_type: &str) {
    let raw = manifest(|m| m["layers"][0]["mediaType"] = media_type.into());
    let Fetched::Manifest(parsed) = parse(&raw).unwrap() else {
        panic!("not a manifest");
    };
    assert_eq!(parsed.layers[0].media_type, media_type);
    assert_eq!(parsed.config.digest, digest('a'));
}

#[rstest]
#[case::most_layers(manifest(|m| m["layers"] = Value::Array(vec![m["layers"][0].clone(); MAX_LAYERS])))]
#[case::largest_config(manifest(|m| m["config"]["size"] = MAX_CONFIG_BYTES.into()))]
fn manifests_at_the_limits_parse(#[case] raw: Vec<u8>) {
    assert!(matches!(parse(&raw).unwrap(), Fetched::Manifest(_)));
}

#[test]
fn an_exact_variant_wins_over_an_earlier_entry_without_one() {
    let index: ImageIndex = serde_json::from_value(json!({"manifests": [
        {"mediaType": OCI_MANIFEST, "digest": digest('1'), "size": 1,
         "platform": {"os": "linux", "architecture": "arm64"}},
        {"mediaType": OCI_MANIFEST, "digest": digest('2'), "size": 1,
         "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
    ]}))
    .unwrap();
    let selected = select_platform(&index, &platform("arm64", Some("v8"))).unwrap();
    assert_eq!(selected.digest, digest('2'));
}

#[test]
fn a_document_with_manifests_is_an_index() {
    let raw = serde_json::to_vec(&json!({"manifests": []})).unwrap();
    assert!(matches!(parse(&raw).unwrap(), Fetched::Index(i) if i.manifests.is_empty()));
}

#[rstest]
#[case::not_json(b"{".to_vec(), "manifest is not JSON")]
#[case::malformed_index(serde_json::to_vec(&json!({"manifests": 1})).unwrap(), "malformed image index")]
#[case::malformed_manifest(serde_json::to_vec(&json!({"schemaVersion": 2})).unwrap(), "malformed image manifest")]
#[case::schema_1(manifest(|m| m["schemaVersion"] = 1.into()), "Unsupported manifest schema version: 1")]
#[case::no_layers(manifest(|m| m["layers"] = json!([])), "manifest has 0 layers")]
#[case::too_many_layers(
    manifest(|m| m["layers"] = Value::Array(vec![m["layers"][0].clone(); MAX_LAYERS + 1])),
    "manifest has 1001 layers"
)]
#[case::config_type(manifest(|m| m["config"]["mediaType"] = "text/plain".into()), "Unexpected config media type: text/plain")]
#[case::config_size(manifest(|m| m["config"]["size"] = (MAX_CONFIG_BYTES + 1).into()), "image config is 16777217 bytes")]
#[case::config_digest(manifest(|m| m["config"]["digest"] = "sha256:../x".into()), "Invalid digest")]
#[case::layer_digest(manifest(|m| m["layers"][0]["digest"] = "sha256:../../../tmp/pwn".into()), "Invalid digest")]
#[case::layer_type(manifest(|m| m["layers"][0]["mediaType"] = "application/x-bzip2".into()), "unsupported layer media type")]
fn malformed_manifests_are_invalid(#[case] raw: Vec<u8>, #[case] reason: &str) {
    let reason_found = invalid_reason(&raw);
    assert!(reason_found.starts_with(reason), "{reason_found}");
}

#[rstest]
#[case::strings(json!({"config": {"Env": ["PATH=/usr/bin", "LANG=C.UTF-8"]}}), &["PATH=/usr/bin", "LANG=C.UTF-8"][..])]
#[case::non_strings_skipped(json!({"config": {"Env": ["A=1", 2, null]}}), &["A=1"][..])]
#[case::no_env(json!({"config": {}}), &[][..])]
#[case::no_config(json!({}), &[][..])]
fn image_env_comes_from_the_config(#[case] config: Value, #[case] env: &[&str]) {
    assert_eq!(config_env(&config), env);
}
