use super::*;
use rstest::rstest;

fn config() -> DockerContainerConfig {
    DockerContainerConfig {
        name: "agent".into(),
        image: "busybox:latest".into(),
        command: vec!["sleep".into(), "1".into()],
        env: vec![],
        ports: vec![
            PortMapping {
                host_port: 8080,
                container_port: 80,
                protocol: "tcp".into(),
            },
            PortMapping {
                host_port: 5353,
                container_port: 53,
                protocol: "udp".into(),
            },
        ],
        volumes: vec![
            VolumeMount {
                host_path: "/srv/data:weird".into(),
                container_path: "/data".into(),
                read_only: true,
            },
            VolumeMount {
                host_path: "/srv/out".into(),
                container_path: "/out".into(),
                read_only: false,
            },
        ],
        memory_bytes: Some(256 << 20),
        cpu_quota: Some(50_000),
        network_mode: Some("qontain-agent".into()),
        extra_hosts: vec!["host.docker.internal:host-gateway".into()],
    }
}

#[test]
fn every_container_is_hardened_by_default() {
    let created = container_config(&config(), &DockerHardening::default());
    let host = created.host_config.unwrap();
    assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
    assert_eq!(host.cap_add, None);
    assert_eq!(host.privileged, Some(false));
    assert_eq!(
        host.security_opt,
        Some(vec!["no-new-privileges:true".to_string()])
    );
    assert_eq!(host.pids_limit, Some(DEFAULT_PIDS_LIMIT));
    assert_eq!(host.init, Some(true));
    assert_eq!(host.readonly_rootfs, Some(false));
    assert_eq!(host.tmpfs, None);
    assert_eq!(host.binds, None, "volumes must not go through bind strings");
    assert_eq!(
        created.user, None,
        "the image's user applies unless configured"
    );
    assert!(is_managed(created.labels.as_ref()));
}

#[test]
fn resources_and_network_reach_the_request_and_swap_adds_nothing() {
    let created = container_config(&config(), &DockerHardening::default());
    assert_eq!(created.image.as_deref(), Some("busybox:latest"));
    assert_eq!(
        created.cmd,
        Some(vec!["sleep".to_string(), "1".to_string()])
    );
    assert_eq!(created.env, None, "no env is sent as none, not as empty");
    let host = created.host_config.unwrap();
    assert_eq!(host.memory, Some(256 << 20));
    assert_eq!(
        host.memory_swap, host.memory,
        "swap must not extend the memory limit"
    );
    assert_eq!(host.cpu_quota, Some(50_000));
    assert_eq!(host.network_mode.as_deref(), Some("qontain-agent"));
    assert_eq!(
        host.extra_hosts,
        Some(vec!["host.docker.internal:host-gateway".to_string()])
    );
}

#[test]
fn hardening_options_reach_the_request() {
    let hardening = DockerHardening {
        user: Some("1000:1000".into()),
        pids_limit: 32,
        readonly_rootfs: true,
        cap_add: vec!["NET_BIND_SERVICE".into()],
    };
    let created = container_config(&config(), &hardening);
    assert_eq!(created.user.as_deref(), Some("1000:1000"));
    let host = created.host_config.unwrap();
    assert_eq!(host.pids_limit, Some(32));
    assert_eq!(host.readonly_rootfs, Some(true));
    assert_eq!(host.tmpfs.unwrap()["/tmp"], READONLY_TMPFS_OPTIONS);
    assert_eq!(host.cap_add, Some(vec!["NET_BIND_SERVICE".to_string()]));
    assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
}

#[rstest]
#[case::read_only(0, "/srv/data:weird", "/data", true)]
#[case::writable(1, "/srv/out", "/out", false)]
fn volumes_become_structured_private_bind_mounts(
    #[case] index: usize,
    #[case] source: &str,
    #[case] target: &str,
    #[case] read_only: bool,
) {
    let mount = mounts(&config()).swap_remove(index);
    assert_eq!(mount.typ, Some(MountType::BIND));
    assert_eq!(
        mount.source.as_deref(),
        Some(source),
        "a ':' stays part of the path"
    );
    assert_eq!(mount.target.as_deref(), Some(target));
    assert_eq!(mount.read_only, Some(read_only));
    let options = mount.bind_options.unwrap();
    assert_eq!(
        options.propagation,
        Some(MountBindOptionsPropagationEnum::RPRIVATE)
    );
    assert_eq!(options.create_mountpoint, Some(true));
}

#[rstest]
#[case::tcp("80/tcp", "8080")]
#[case::udp("53/udp", "5353")]
fn ports_publish_on_loopback_only(#[case] key: &str, #[case] host_port: &str) {
    let bindings = port_bindings(&config());
    let binding = &bindings[key].as_ref().unwrap()[0];
    assert_eq!(binding.host_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(binding.host_port.as_deref(), Some(host_port));
    assert!(exposed_ports(&config()).contains(&key.to_string()));
}

#[rstest]
#[case::no_labels(None, false)]
#[case::empty(Some(HashMap::new()), false)]
#[case::someone_elses(Some(HashMap::from([("com.example".to_string(), "x".to_string())])), false)]
#[case::ours(Some(HashMap::from([(MANAGED_LABEL.to_string(), "true".to_string())])), true)]
fn only_labelled_containers_count_as_ours(
    #[case] labels: Option<HashMap<String, String>>,
    #[case] ours: bool,
) {
    assert_eq!(is_managed(labels.as_ref()), ours);
}

#[test]
fn each_agent_gets_its_own_network() {
    assert_eq!(network_name("researcher"), "qontain-researcher");
}

#[rstest]
#[case::named(Some("qontain0"), Some("0123456789abcdef"), Some("qontain0"))]
#[case::derived_from_the_id(None, Some("0123456789abcdef"), Some("br-0123456789ab"))]
#[case::short_id(None, Some("abc"), Some("br-abc"))]
#[case::no_id(None, None, None)]
fn a_bridge_is_named_by_its_option_or_its_id(
    #[case] option: Option<&str>,
    #[case] id: Option<&str>,
    #[case] bridge: Option<&str>,
) {
    let options =
        option.map(|name| HashMap::from([(BRIDGE_NAME_OPTION.to_string(), name.to_string())]));
    assert_eq!(bridge_name(options.as_ref(), id).as_deref(), bridge);
}
