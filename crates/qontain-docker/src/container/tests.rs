use super::*;

fn config() -> DockerContainerConfig {
    DockerContainerConfig {
        name: "agent".into(),
        image: "busybox:latest".into(),
        command: vec!["sleep".into(), "1".into()],
        env: vec![],
        ports: vec![PortMapping {
            host_port: 8080,
            container_port: 80,
            protocol: "tcp".into(),
        }],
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
        network_mode: None,
        extra_hosts: vec![],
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
    assert_eq!(
        host.memory_swap, host.memory,
        "swap must not extend the memory limit"
    );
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

#[test]
fn volumes_become_structured_bind_mounts() {
    let mounts = mounts(&config());
    assert_eq!(mounts.len(), 2);
    // A ':' in the path stays part of the path.
    assert_eq!(mounts[0].source.as_deref(), Some("/srv/data:weird"));
    assert_eq!(mounts[0].target.as_deref(), Some("/data"));
    assert_eq!(mounts[0].read_only, Some(true));
    assert_eq!(mounts[1].read_only, Some(false));
    for mount in &mounts {
        assert_eq!(mount.typ, Some(MountType::BIND));
        let options = mount.bind_options.as_ref().unwrap();
        assert_eq!(
            options.propagation,
            Some(MountBindOptionsPropagationEnum::RPRIVATE)
        );
    }
}

#[test]
fn ports_publish_on_loopback_only() {
    let bindings = port_bindings(&config());
    let binding = &bindings["80/tcp"].as_ref().unwrap()[0];
    assert_eq!(binding.host_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(binding.host_port.as_deref(), Some("8080"));
    assert!(exposed_ports(&config()).contains(&"80/tcp".to_string()));
}

#[test]
fn only_labelled_containers_count_as_ours() {
    assert!(!is_managed(None));
    assert!(!is_managed(Some(&HashMap::new())));
    let other = HashMap::from([("com.example".to_string(), "x".to_string())]);
    assert!(!is_managed(Some(&other)));
    let ours = HashMap::from([(MANAGED_LABEL.to_string(), "true".to_string())]);
    assert!(is_managed(Some(&ours)));
}
