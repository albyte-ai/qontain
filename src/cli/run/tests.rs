use super::*;
use clap::Parser;

#[derive(Parser)]
struct RunCli {
    #[command(subcommand)]
    command: Sub,
}

#[derive(clap::Subcommand)]
enum Sub {
    Run(RunArgs),
}

fn parse(argv: &[OsString]) -> RunArgs {
    let mut full: Vec<OsString> = vec!["qontain".into()];
    full.extend(argv.iter().cloned());
    let Sub::Run(args) = RunCli::try_parse_from(full).unwrap().command;
    args
}

#[test]
fn foreground_args_round_trip_every_field() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Qontainfile.yaml");
    std::fs::write(&file, "").unwrap();
    let canonical = std::fs::canonicalize(dir.path()).unwrap();
    let args = RunArgs {
        image: Some("worker:1".into()),
        name: Some("ignored".into()),
        port: vec!["8080:80".into(), "9090:90".into()],
        env: vec!["A=1".into(), "B=x=y".into()],
        volume: vec![format!("{}:/data:ro", dir.path().display())],
        budget_tokens: Some(100),
        budget_cost: Some(0.5),
        network: Some("net".into()),
        detach: true,
        file: Some(file.to_string_lossy().into_owned()),
        accept_image_policy: true,
    };
    let name = AgentName::parse("worker-abc").unwrap();
    let rerun = parse(&foreground_args(&args, &name).unwrap());
    assert_eq!(
        rerun,
        RunArgs {
            name: Some("worker-abc".into()),
            detach: false,
            volume: vec![format!("{}:/data:ro", canonical.display())],
            file: Some(
                canonical
                    .join("Qontainfile.yaml")
                    .to_string_lossy()
                    .into_owned()
            ),
            ..args
        }
    );
}

#[test]
fn an_image_that_looks_like_a_flag_stays_positional() {
    let args = RunArgs {
        image: Some("-x".into()),
        ..Default::default()
    };
    let name = AgentName::parse("w").unwrap();
    assert_eq!(
        parse(&foreground_args(&args, &name).unwrap())
            .image
            .as_deref(),
        Some("-x")
    );
}

fn spec_with(yaml_tail: &str) -> AgentSpec {
    AgentSpec::parse(&format!(
        "name: a\nversion: \"1\"\nruntime:\n  base: alpine:3.22\nmodel: none\nentrypoint: run.sh\n{yaml_tail}"
    ))
    .unwrap()
}

fn flags(tokens: Option<u64>, cost: Option<f64>) -> RunArgs {
    RunArgs {
        budget_tokens: tokens,
        budget_cost: cost,
        ..Default::default()
    }
}

#[test]
fn cli_budget_flags_override_the_qontainfile() {
    let spec = spec_with("budget:\n  max_tokens: 5\n  max_tool_calls: 3\n");
    let budget = effective_budget(&spec, &flags(Some(100), Some(0.5)))
        .unwrap()
        .unwrap();
    assert_eq!(budget.max_tokens, Some(100));
    assert_eq!(budget.max_cost_usd, Some(0.5));
    assert_eq!(budget.max_tool_calls, Some(3));

    assert!(
        effective_budget(&spec_with(""), &flags(None, None))
            .unwrap()
            .is_none()
    );
}

#[test]
fn cli_budget_flags_are_validated() {
    let spec = spec_with("");
    for args in [
        flags(Some(0), None),
        flags(None, Some(f64::NAN)),
        flags(None, Some(f64::INFINITY)),
        flags(None, Some(0.0)),
        flags(None, Some(-1.0)),
    ] {
        assert!(effective_budget(&spec, &args).is_err());
    }
}

#[test]
fn generated_names_stay_valid() {
    let long = "a".repeat(63);
    let name = generated_name(&long).unwrap();
    assert_eq!(name.as_str().len(), 63);
    assert!(
        generated_name("short")
            .unwrap()
            .as_str()
            .starts_with("short-")
    );
}

#[test]
fn an_image_asking_for_hosts_or_tools_needs_the_operators_grant() {
    let spec = spec_with(
        "tools: [search]\npermissions:\n  network:\n    outbound: [api.anthropic.com]\n\
         budget:\n  max_tokens: 1000\n",
    );
    let err = image_policy("researcher:0.1", &spec, false)
        .unwrap_err()
        .to_string();
    for needle in [
        "researcher:0.1",
        "[api.anthropic.com]",
        "tools [search]",
        "max_tokens=1000",
        "--accept-image-policy",
        "--file",
    ] {
        assert!(err.contains(needle), "{needle}: {err}");
    }
    let granted = image_policy("researcher:0.1", &spec, true)
        .unwrap()
        .unwrap();
    assert!(granted.contains("api.anthropic.com"), "{granted}");

    let tools_only = spec_with("tools: [search]\n");
    assert!(image_policy("t:1", &tools_only, false).is_err());
    let asks_nothing = spec_with("budget:\n  max_tokens: 5\n");
    assert_eq!(image_policy("quiet:1", &asks_nothing, false).unwrap(), None);
}

#[test]
fn allowed_tools_merge_tools_and_tools_allowed() {
    let spec = spec_with("tools: [search, fetch]\npermissions:\n  tools_allowed: [fetch, calc]\n");
    assert_eq!(spec.broker_tools(), vec!["search", "fetch", "calc"]);
}
