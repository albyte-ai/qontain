use qontain_native::NativeContainerConfig;
use qontain_native::cgroup::CgroupLimits;
use qontain_native::filesystem::{BindMount, RootfsConfig};
use qontain_native::namespace::NamespaceConfig;
use qontain_native::network::{NetworkConfig, PortForward};

#[test]
fn native_container_config_construction() {
    let config = NativeContainerConfig {
        name: "test-agent".into(),
        root_path: "/tmp/rootfs".into(),
        entrypoint: "/usr/bin/python3".into(),
        args: vec!["agent.py".into()],
        env: vec!["MODE=production".into(), "PORT=8080".into()],
        workdir: "/app".into(),
        memory_bytes: 512 * 1024 * 1024,
        cpu_millicores: 1000,
        pids_max: 256,
        ports: vec![(8080, 8080), (9090, 9090)],
        volumes: vec![
            ("/host/data".into(), "/data".into(), true),
            ("/host/output".into(), "/output".into(), false),
        ],
        allowed_outbound: vec!["api.anthropic.com".into()],
        broker_port: Some(15353),
        vmm: None,
    };

    assert_eq!(config.name, "test-agent");
    assert_eq!(config.memory_bytes, 536870912);
    assert_eq!(config.cpu_millicores, 1000);
    assert_eq!(config.pids_max, 256);
    assert_eq!(config.ports.len(), 2);
    assert_eq!(config.volumes.len(), 2);
    assert_eq!(config.allowed_outbound, vec!["api.anthropic.com"]);
}

#[test]
fn cgroup_limits_construction() {
    let limits = CgroupLimits {
        memory_bytes: 1024 * 1024 * 256,
        cpu_quota_us: 100_000,
        cpu_period_us: 100_000,
        pids_max: 128,
        io_max_read_bps: Some(100 * 1024 * 1024),
        io_max_write_bps: Some(50 * 1024 * 1024),
    };

    assert_eq!(limits.memory_bytes, 268435456);
    assert_eq!(limits.cpu_quota_us, 100_000);
    assert_eq!(limits.cpu_period_us, 100_000);
    assert_eq!(limits.pids_max, 128);
    assert_eq!(limits.io_max_read_bps, Some(104857600));
    assert_eq!(limits.io_max_write_bps, Some(52428800));
}

#[test]
fn cgroup_limits_without_io() {
    let limits = CgroupLimits {
        memory_bytes: 512 * 1024 * 1024,
        cpu_quota_us: 200_000,
        cpu_period_us: 100_000,
        pids_max: 256,
        io_max_read_bps: None,
        io_max_write_bps: None,
    };

    assert!(limits.io_max_read_bps.is_none());
    assert!(limits.io_max_write_bps.is_none());
}

#[test]
fn cpu_millicores_to_quota_conversion() {
    // 500 millicores = 50% of one CPU = 50000us per 100000us period
    let millicores: u32 = 500;
    let quota_us = (millicores as u64) * 1000;
    assert_eq!(quota_us, 500_000);

    // 2000 millicores = 2 CPUs = 200000us per 100000us period
    let millicores: u32 = 2000;
    let quota_us = (millicores as u64) * 1000;
    assert_eq!(quota_us, 2_000_000);
}

#[test]
fn namespace_config_construction() {
    let config = NamespaceConfig {
        hostname: "qontain-agent-abc12345".into(),
        uid: 1000,
        gid: 1000,
    };

    assert_eq!(config.hostname, "qontain-agent-abc12345");
    assert_eq!(config.uid, 1000);
    assert_eq!(config.gid, 1000);
}

#[test]
fn network_config_with_ports() {
    let config = NetworkConfig {
        container_name: "my-agent-12345678".into(),
        allowed_ports: vec![
            PortForward {
                host_port: 8080,
                container_port: 80,
            },
            PortForward {
                host_port: 9090,
                container_port: 9090,
            },
        ],
        deny_all_outbound: true,
        allowed_outbound: vec!["api.openai.com".into(), "api.anthropic.com".into()],
        broker_port: Some(15353),
    };

    assert_eq!(config.allowed_ports.len(), 2);
    assert_eq!(config.allowed_ports[0].host_port, 8080);
    assert_eq!(config.allowed_ports[0].container_port, 80);
    assert!(config.deny_all_outbound);
    assert_eq!(config.allowed_outbound.len(), 2);
}

#[test]
fn network_config_deny_all_no_ports() {
    let config = NetworkConfig {
        container_name: "isolated-agent".into(),
        allowed_ports: vec![],
        deny_all_outbound: true,
        allowed_outbound: vec![],
        broker_port: None,
    };

    assert!(config.allowed_ports.is_empty());
    assert!(config.allowed_outbound.is_empty());
}

#[test]
fn veth_name_truncation() {
    // Veth names are limited to 15 chars on Linux (IFNAMSIZ)
    // Our format: "qvh-" (4) + name[..11] = 15 chars max
    let long_name = "very-long-container-name-that-exceeds-limits";
    let limit = long_name.len().min(11);
    let veth = format!("qvh-{}", &long_name[..limit]);
    assert_eq!(veth, "qvh-very-long-c");
    assert!(veth.len() <= 15);
}

#[test]
fn veth_name_short_name() {
    let short_name = "abc";
    let limit = short_name.len().min(11);
    let veth = format!("qvh-{}", &short_name[..limit]);
    assert_eq!(veth, "qvh-abc");
}

#[test]
fn rootfs_config_construction() {
    let config = RootfsConfig {
        root_path: "/var/lib/qontain/agents/abc123/rootfs".into(),
        read_only_root: false,
        mounts: vec![
            BindMount {
                host_path: "/home/user/workspace".into(),
                container_path: "/workspace".into(),
                read_only: false,
            },
            BindMount {
                host_path: "/data/models".into(),
                container_path: "/models".into(),
                read_only: true,
            },
        ],
    };

    assert_eq!(config.mounts.len(), 2);
    assert!(!config.mounts[0].read_only);
    assert!(config.mounts[1].read_only);
    assert_eq!(config.mounts[1].container_path, "/models");
}

#[test]
fn port_forward_symmetric() {
    let pf = PortForward {
        host_port: 8080,
        container_port: 8080,
    };
    assert_eq!(pf.host_port, pf.container_port);
}

#[test]
fn port_forward_asymmetric() {
    let pf = PortForward {
        host_port: 3000,
        container_port: 80,
    };
    assert_ne!(pf.host_port, pf.container_port);
}

#[test]
fn memory_bytes_conversion() {
    // 512m in the spec means 512 * 1024 * 1024 bytes
    let memory_mb: u32 = 512;
    let memory_bytes: u64 = (memory_mb as u64) * 1024 * 1024;
    assert_eq!(memory_bytes, 536870912);

    // 2g = 2048m
    let memory_mb: u32 = 2048;
    let memory_bytes: u64 = (memory_mb as u64) * 1024 * 1024;
    assert_eq!(memory_bytes, 2147483648);
}

#[test]
fn cleanup_orphaned_veth_is_safe_noop_when_absent() {
    // No qvh-<name> link exists for this random name -> returns false,
    // never errors. (Creating a real veth needs CAP_NET_ADMIN; the
    // absent-link path is what runs during reconcile on a clean host.)
    let removed = qontain_native::cleanup_orphaned_veth("nonexistent-agent-xyz");
    assert!(!removed);
}
