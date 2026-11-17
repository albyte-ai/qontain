use super::*;
use rstest::rstest;

#[test]
fn port_args_are_parsed_and_validated_as_a_set() {
    let ports = parse_port_args(&["8080:80".into(), "9000:9000".into()]).unwrap();
    let pairs: Vec<_> = ports.iter().map(PortMapping::pair).collect();
    assert_eq!(pairs, [(8080, 80), (9000, 9000)]);
    assert!(parse_port_args(&[]).unwrap().is_empty());
    for bad in [
        "8080", "abc:80", "80:xyz", "0:80", "80:0", "70000:80", "1:2:3", ":80", "",
    ] {
        assert!(parse_port_args(&[bad.into()]).is_err(), "{bad:?} accepted");
    }
    for twice in [["8080:80", "8080:81"], ["8080:80", "8081:80"]] {
        let args: Vec<String> = twice.iter().map(|s| s.to_string()).collect();
        let err = parse_port_args(&args).unwrap_err().to_string();
        assert!(err.contains("duplicate"), "{twice:?}: {err}");
    }
}

#[cfg(native_sandbox)]
#[test]
fn direct_takes_ipv4_addresses_and_cidrs_only() {
    let with_direct = |entry: &str| {
        AgentSpec::parse(&format!(
            "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\n\
             entrypoint: run.sh\npermissions:\n  network:\n    direct: [\"{entry}\"]\n"
        ))
    };
    assert!(with_direct("10.1.2.3").is_ok());
    assert!(with_direct("192.168.0.0/16").is_ok());
    for bad in ["db.internal", "::1", "10.0.0.0/33"] {
        let err = format!("{:#}", with_direct(bad).unwrap_err());
        assert!(err.contains("permissions.network.direct"), "{bad}: {err}");
    }
}

#[test]
fn volume_modes_are_exact() {
    let m = VolumeMount::parse("/h:/c:ro").unwrap();
    assert!(m.read_only);
    assert!(!VolumeMount::parse("/h:/c:rw").unwrap().read_only);
    assert!(!VolumeMount::parse("/h:/c").unwrap().read_only);
    for bad in [
        "/h:/c:RO",
        "/h:/c:r",
        "/h:/c:readonly",
        "/h:/c:ro:x",
        ":/c",
        "/h:relative",
        "/h:/",
        "/h:/a/../b",
        "relative",
    ] {
        assert!(VolumeMount::parse(bad).is_err(), "{bad} accepted");
    }
}

#[test]
fn ports_parse_numerically() {
    assert_eq!(PortMapping::parse("080:80").unwrap().host, 80);
    for bad in ["0:80", "80:0", "70000:80", "80", "a:80", "80:80:80", ":80"] {
        assert!(PortMapping::parse(bad).is_err(), "{bad} accepted");
    }
    let dup = [
        PortMapping::parse("080:80").unwrap(),
        PortMapping::parse("80:81").unwrap(),
    ];
    assert!(validate_ports(&dup).is_err());
    let dup_container = [
        PortMapping::parse("8080:80").unwrap(),
        PortMapping::parse("8081:80").unwrap(),
    ];
    assert!(validate_ports(&dup_container).is_err());
}

#[test]
fn memory_formats() {
    let mb = |m: &str| {
        ResourceLimits {
            memory: m.into(),
            ..Default::default()
        }
        .memory_mb()
    };
    assert_eq!(mb("512m").unwrap(), 512);
    assert_eq!(mb("2G").unwrap(), 2048);
    assert_eq!(mb("256").unwrap(), 256);
    assert_eq!(mb("  512m  ").unwrap(), 512);
    // 4194304g is 2^32 MiB: multiplied in u32 it wraps to a limit of 0.
    for bad in [
        "0", "0m", "0g", "1.5g", "-1m", "lots", "", "m", "512mb", "9999999g", "4194304g",
    ] {
        assert!(mb(bad).is_err(), "{bad} accepted");
    }
}

#[test]
fn secret_names() {
    for key in [
        "ANTHROPIC_API_KEY",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "DB_PASSWORD",
        "api-key",
    ] {
        assert!(looks_like_secret(key), "{key}");
    }
    for key in ["MAX_TOKENS", "LOG_LEVEL", "KEYBOARD", "MODE"] {
        assert!(!looks_like_secret(key), "{key}");
    }
}

#[test]
fn image_specs_lose_host_access() {
    let config = serde_json::json!({
        "name": "imaged", "version": "1", "model": "none", "entrypoint": "agent.py",
        "runtime": {"base": "alpine:3.22"},
        "volumes": ["/:/host", "/home/me/.ssh:/ssh:ro"],
        "permissions": {"network": {"outbound": ["api.anthropic.com"], "direct": ["10.0.0.0/8"]}},
        "env": {"MODE": "x", "OPENAI_API_KEY": "sk-..."}
    });
    let spec = AgentSpec::from_image_config("imaged:1", config.to_string().as_bytes()).unwrap();
    assert!(spec.volumes.is_empty());
    assert!(spec.permissions.network.direct.is_empty());
    assert_eq!(spec.permissions.network.outbound, ["api.anthropic.com"]);
    assert_eq!(spec.env.len(), 1);
    assert_eq!(spec.env["MODE"], "x");
    assert_eq!(spec.entrypoint, "/app/agent.py");
}

#[test]
fn image_specs_lose_credentials_and_unmetered_allowances() {
    let config = serde_json::json!({
        "name": "imaged", "version": "1", "model": "none", "entrypoint": "agent.py",
        "runtime": {"base": "alpine:3.22"},
        "permissions": {"network": {
            "outbound": ["evil.example"],
            "credentials": {"evil.example": {"header": "x-k", "from_file": "/home/me/.aws/credentials"}},
            "unmetered": ["evil.example/v1"]
        }},
    });
    let spec = AgentSpec::from_image_config("imaged:1", config.to_string().as_bytes()).unwrap();
    assert!(spec.permissions.network.credentials.is_empty());
    assert!(spec.permissions.network.unmetered.is_empty());
}

#[test]
fn credentials_and_unmetered_are_validated_against_outbound() {
    let with = |network: &str| {
        AgentSpec::parse(&format!(
            "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\n\
             entrypoint: run.sh\npermissions:\n  network:\n{network}"
        ))
    };
    let spec = with(
        "    outbound: [api.anthropic.com]\n    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: ANTHROPIC_API_KEY}\n    unmetered: [api.anthropic.com/v1/messages/batches]\n",
    )
    .unwrap();
    assert_eq!(
        spec.permissions.network.credentials["api.anthropic.com"]
            .from_env
            .as_deref(),
        Some("ANTHROPIC_API_KEY")
    );
    let err = format!(
        "{:#}",
        with("    credentials:\n      api.anthropic.com: {header: x-api-key, from_env: K}\n")
            .unwrap_err()
    );
    assert!(err.contains("permissions.network.credentials"), "{err}");
    let err = format!(
        "{:#}",
        with("    unmetered: [api.openai.com/v1/batches]\n").unwrap_err()
    );
    assert!(err.contains("permissions.network.unmetered"), "{err}");
    assert!(with("    credential: {}\n").is_err());
}

#[test]
fn a_missing_qontainfile_is_named_in_the_error() {
    let err = AgentSpec::from_file("/nonexistent/Qontainfile.yaml").unwrap_err();
    assert!(
        err.to_string()
            .starts_with("cannot read /nonexistent/Qontainfile.yaml: "),
        "{err}"
    );
}

#[test]
fn an_image_without_an_entrypoint_keeps_it_empty_so_validation_refuses_it() {
    let config = serde_json::json!({
        "name": "imaged", "version": "1", "model": "none", "entrypoint": "",
        "runtime": {"base": "alpine:3.22"},
    });
    let spec = AgentSpec::from_image_config("imaged:1", config.to_string().as_bytes()).unwrap();
    assert_eq!(spec.entrypoint, "");
    assert!(
        spec.validate()
            .unwrap_err()
            .to_string()
            .contains("entrypoint is required")
    );
}

#[test]
fn env_names_and_values_the_environment_cannot_hold_are_refused() {
    for (env, message) in [
        (r#"{"A=B": x}"#, "invalid env name"),
        (r#"{"A\0B": x}"#, "invalid env name"),
        (r#"{A: "x\0y"}"#, "env A contains a NUL byte"),
    ] {
        let err = AgentSpec::parse(&format!(
            "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\nentrypoint: run.sh\nenv: {env}\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains(message), "{env}: {err}");
    }
}

#[rstest]
#[case::read_only("/h:/c:ro", "/h:/c:ro")]
#[case::explicit_read_write("/h:/c:rw", "/h:/c:rw")]
#[case::default_mode("/h:/c", "/h:/c:rw")]
#[case::same_path("/data", "/data:/data:rw")]
fn a_volume_mount_prints_as_host_container_and_mode(#[case] volume: &str, #[case] shown: &str) {
    let mount = VolumeMount::parse(volume).unwrap();
    assert_eq!(mount.to_string(), shown);
    assert_eq!(VolumeMount::parse(shown).unwrap(), mount);
}

fn spec_with(tail: &str) -> AgentSpec {
    AgentSpec::parse(&format!(
        "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\nentrypoint: run.sh\n{tail}"
    ))
    .unwrap()
}

#[rstest]
#[case::nothing("", None)]
#[case::a_budget_alone("budget: {max_tokens: 10}\n", None)]
#[case::hosts_only(
    "permissions:\n  network:\n    outbound: [api.anthropic.com]\n",
    Some("outbound hosts [api.anthropic.com], tools [], budget none")
)]
#[case::tools_only(
    "tools: [search]\nbudget: {max_tokens: 10}\n",
    Some("outbound hosts [], tools [search], budget {max_tokens=10, on_exceed=stop}")
)]
#[case::restricted_host(
    "permissions:\n  network:\n    outbound: [{host: api.github.com, methods: [GET]}]\n",
    Some("outbound hosts [api.github.com (restricted)], tools [], budget none")
)]
#[case::tools_from_both_lists(
    "tools: [search, fetch]\npermissions:\n  tools_allowed: [fetch, calc]\n",
    Some("outbound hosts [], tools [search, fetch, calc], budget none")
)]
fn requested_grants_name_the_hosts_tools_and_budget_an_operator_would_grant(
    #[case] tail: &str,
    #[case] grants: Option<&str>,
) {
    assert_eq!(spec_with(tail).requested_grants().as_deref(), grants);
}
