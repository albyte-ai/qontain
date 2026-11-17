use super::*;

#[test]
fn file_volumes_are_refused_and_directories_shared() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.json");
    std::fs::write(&file, "{}").unwrap();
    let check = |host: &Path| check_shareable(&host.display().to_string(), "/app/config.json");
    let err = check(&file).unwrap_err().to_string();
    assert!(err.contains("not a directory"), "{err}");
    check(dir.path()).unwrap();
    assert!(check(&dir.path().join("missing")).is_err());
}

fn volume(host: &str, guest: &str, read_only: bool) -> Volume {
    Volume {
        host: host.into(),
        guest: guest.into(),
        read_only,
    }
}

fn two_volumes() -> [Volume; 2] {
    [
        volume("/data/ro", "/ro", true),
        volume("/data/rw", "/rw", false),
    ]
}

#[test]
fn read_only_volumes_are_never_writable_by_the_vmm() {
    let run = Path::new("/home/u/.qontain/run/w");
    let plan = plan(
        run,
        &run.join("rootfs"),
        true,
        &two_volumes(),
        &[],
        "agent.sh",
        VmmView::Host,
    );
    assert_eq!(plan.writable, ["/home/u/.qontain/run/w", "/data/rw"]);
    assert!(!plan.writable.iter().any(|w| w == "/data/ro"));
    // The guest still mounts both, the read-only one read-only.
    assert_eq!(plan.shares.len(), 2);
    assert!(plan.helper_args.contains(&"qontain0:/ro:ro".to_string()));
    assert!(plan.helper_args.contains(&"qontain1:/rw".to_string()));
    assert_eq!(plan.root, "/home/u/.qontain/run/w/rootfs");
    assert!(plan.binds.is_empty(), "the host view needs no binds");
}

#[test]
fn a_minimal_view_binds_read_only_volumes_read_only_where_libkrun_shares_them() {
    let run = Path::new("/root/.qontain/run/w");
    let ports = [PortMapping::parse("8080:80").unwrap()];
    let plan = plan(
        run,
        &run.join("rootfs"),
        true,
        &two_volumes(),
        &ports,
        "agent.sh",
        VmmView::Minimal,
    );
    assert_eq!(plan.root, VIEW_ROOT);
    assert_eq!(
        plan.binds,
        [
            Bind {
                host: run.join("vsock"),
                at: VIEW_SOCKETS.into(),
                read_only: false,
            },
            Bind {
                host: "/data/ro".into(),
                at: "/vm/volumes/0".into(),
                read_only: true,
            },
            Bind {
                host: "/data/rw".into(),
                at: "/vm/volumes/1".into(),
                read_only: false,
            },
        ]
    );
    // libkrun shares exactly the bound paths, so a read-only volume is
    // read-only on the host side whatever the guest does.
    assert_eq!(
        plan.shares,
        [
            ("qontain0".to_string(), "/vm/volumes/0".to_string()),
            ("qontain1".to_string(), "/vm/volumes/1".to_string()),
        ]
    );
    assert_eq!(plan.writable, [VIEW_ROOT, VIEW_SOCKETS, "/vm/volumes/1"]);
    // The VMM uses its own paths; the host connects to host paths.
    let sockets: Vec<&Path> = plan.vsock.iter().map(|p| p.host_socket.as_path()).collect();
    assert_eq!(
        sockets,
        [
            Path::new("/vm/sockets/broker.sock"),
            Path::new("/vm/sockets/port-8080.sock")
        ]
    );
    assert_eq!(plan.forwards, [(8080, run.join("vsock/port-8080.sock"))]);
    assert!(
        !plan
            .binds
            .iter()
            .any(|b| b.host.starts_with(run.join("rootfs")))
    );
}

#[test]
fn two_host_ports_for_one_guest_port_get_their_own_sockets() {
    let run = Path::new("/r");
    let ports = [
        PortMapping::parse("8080:80").unwrap(),
        PortMapping::parse("8081:80").unwrap(),
    ];
    let plan = plan(
        run,
        Path::new("/r/rootfs"),
        false,
        &[],
        &ports,
        "a",
        VmmView::Host,
    );
    let sockets: Vec<&PathBuf> = plan.forwards.iter().map(|(_, s)| s).collect();
    assert_eq!(
        sockets,
        [
            &run.join("vsock/port-8080.sock"),
            &run.join("vsock/port-8081.sock")
        ]
    );
    let vsock_ports: Vec<u32> = plan.vsock.iter().map(|v| v.port).collect();
    let (first, second) = (PUBLISH_VSOCK_BASE, PUBLISH_VSOCK_BASE + 1);
    assert_eq!(vsock_ports, [first, second]);
    assert_eq!(
        plan.helper_args,
        [
            "--publish".to_string(),
            format!("{first}:80"),
            "--publish".to_string(),
            format!("{second}:80"),
            "--exec".to_string(),
            "a".to_string()
        ]
    );
}

#[test]
fn the_broker_socket_is_in_the_sockets_dir() {
    let plan = plan(
        Path::new("/r"),
        Path::new("/r/rootfs"),
        true,
        &[],
        &[],
        "a",
        VmmView::Host,
    );
    assert_eq!(plan.vsock[0].host_socket, Path::new("/r/vsock/broker.sock"));
    assert_eq!(broker_socket(Path::new("/r")), plan.vsock[0].host_socket);
    assert!(!plan.vsock[0].host_connects);
}

#[test]
fn attribution_addresses_are_stable_and_never_routable() {
    let a = attribution_addr("worker");
    assert_eq!(a, attribution_addr("worker"));
    assert_ne!(a, attribution_addr("worker-2"));
    let mut seen = std::collections::HashSet::new();
    for n in 0..2000 {
        let addr = attribution_addr(&format!("agent-{n}"));
        let std::net::IpAddr::V4(ip) = addr.ip() else {
            panic!("ipv4")
        };
        let [first, second, third, fourth] = ip.octets();
        assert_eq!([first, second], [0, 77]);
        assert!(
            (1..=254).contains(&third) && (1..=254).contains(&fourth),
            "{ip}"
        );
        assert_eq!(addr.port(), 0);
        seen.insert(ip);
    }
    assert!(
        seen.len() > 1900,
        "names spread over the range: {}",
        seen.len()
    );
}

#[test]
fn attribution_is_fnv_1a_of_the_name() {
    // FNV-1a("a") = 0xaf63dc4c8601ec8c: 0x8c % 254 + 1 and 0xec % 254 + 1
    // come from its low bytes.
    let hash: u64 = 0xaf63_dc4c_8601_ec8c;
    let expected =
        std::net::Ipv4Addr::new(0, 77, (hash % 254) as u8 + 1, ((hash >> 8) % 254) as u8 + 1);
    assert_eq!(attribution_addr("a").ip(), expected);
}
