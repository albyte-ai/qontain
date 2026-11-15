use super::*;
use rstest::rstest;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn parses_every_option_and_keeps_the_command_verbatim() {
    let config = Config::parse(&args(&[
        "--broker",
        "1024",
        "--publish",
        "2001:8080",
        "--publish",
        "2002:9090",
        "--mount",
        "qontain0:/app:ro",
        "--mount",
        "qontain1:/data",
        "--user",
        "2000:3000",
        "--exec",
        "/app/agent.py",
        "--broker",
        "-v",
    ]))
    .unwrap();
    assert_eq!(
        config,
        Config {
            broker: Some(1024),
            publish: vec![
                Published {
                    vsock_port: 2001,
                    tcp_port: 8080
                },
                Published {
                    vsock_port: 2002,
                    tcp_port: 9090
                },
            ],
            volumes: vec![
                Volume {
                    tag: "qontain0".into(),
                    path: "/app".into(),
                    read_only: true
                },
                Volume {
                    tag: "qontain1".into(),
                    path: "/data".into(),
                    read_only: false
                },
            ],
            user: AgentIds {
                uid: 2000,
                gid: 3000
            },
            command: args(&["/app/agent.py", "--broker", "-v"]),
        }
    );
}

#[test]
fn the_agent_runs_as_1000_unless_told_otherwise() {
    let config = Config::parse(&args(&["--exec", "a"])).unwrap();
    assert_eq!(
        config.user,
        AgentIds {
            uid: 1000,
            gid: 1000
        }
    );
    assert_eq!(config.broker, None);
    assert!(config.publish.is_empty() && config.volumes.is_empty());
}

#[rstest]
#[case::no_exec(&["--broker", "1"], "missing `--exec CMD`")]
#[case::empty_exec(&["--exec"], "missing `--exec CMD`")]
#[case::unknown_flag(&["--bogus", "--exec", "a"], "unexpected argument \"--bogus\"")]
#[case::broker_without_value(&["--broker"], "--broker needs a vsock port")]
#[case::publish_without_value(&["--publish"], "--publish needs VSOCK_PORT:TCP_PORT")]
#[case::mount_without_value(&["--mount"], "--mount needs TAG:PATH[:ro]")]
#[case::user_without_value(&["--user"], "--user needs UID:GID")]
#[case::bad_broker_port(&["--broker", "x", "--exec", "a"], "bad vsock port \"x\"")]
#[case::publish_without_colon(&["--publish", "1", "--exec", "a"], "bad --publish \"1\"")]
#[case::bad_publish_vsock_port(&["--publish", "x:1", "--exec", "a"], "bad vsock port \"x\"")]
#[case::bad_publish_tcp_port(&["--publish", "1:70000", "--exec", "a"], "bad tcp port \"70000\"")]
#[case::mount_without_path(&["--mount", "x", "--exec", "a"], "bad --mount \"x\"")]
#[case::bad_mount_mode(&["--mount", "x:/p:rw2", "--exec", "a"], "bad mount mode \"rw2\"")]
fn malformed_command_lines_are_refused(#[case] argv: &[&str], #[case] reason: &str) {
    assert_eq!(Config::parse(&args(argv)).unwrap_err(), reason);
}

#[rstest]
#[case::root_uid_and_gid("0:0", "the agent cannot run as root")]
#[case::root_uid("0:1000", "the agent cannot run as root")]
#[case::root_gid("1000:0", "the agent cannot run as root")]
#[case::unchanged_gid("1000:4294967295", "4294967295 is not a usable uid or gid")]
#[case::unchanged_uid("4294967295:1000", "4294967295 is not a usable uid or gid")]
#[case::not_a_number("x:1", "bad --user \"x:1\"")]
#[case::bad_gid("1:x", "bad --user \"1:x\"")]
#[case::no_gid("1000", "bad --user \"1000\"")]
fn the_agent_never_keeps_a_root_identity(#[case] user: &str, #[case] reason: &str) {
    let err = Config::parse(&args(&["--user", user, "--exec", "a"])).unwrap_err();
    assert_eq!(err, reason);
}
