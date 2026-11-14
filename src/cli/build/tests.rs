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
