//! Entrypoint wrapper inside a qontain vsock-only microVM. The guest has no
//! network device, so this relays the broker and published ports over vsock:
//!
//!   qontain-guest [--broker VSOCK_PORT] [--publish VSOCK_PORT:TCP_PORT]...
//!                 [--mount TAG:PATH[:ro]]... [--user UID:GID] --exec CMD [ARGS...]
//!
//! libkrun passes these on the guest kernel command line after its own
//! `--`, where the kernel would swallow a second `--`, hence `--exec`.
//!
//! `--broker`: connections to 127.0.0.1:9118 go to the host's vsock port.
//! `--publish`: connections the host makes to a vsock port go to
//! 127.0.0.1:TCP_PORT in the guest.
//! `--mount`: mount virtio-fs device TAG at PATH (a volume).
//! `--user`: the uid and gid the agent runs as (default 1000:1000), with no
//! supplementary groups and no_new_privs set. The helper mounts as root,
//! but the agent never is, and with no_new_privs no setuid program in the
//! image can make it root again, so it cannot remount a read-only volume
//! writable. Volumes are mounted nosuid and nodev as well. On Linux hosts a
//! read-only volume is also read-only on the host side of virtio-fs; on
//! macOS these guest-side measures are what enforces it.

#[cfg(target_os = "linux")]
mod agent;
#[cfg(target_os = "linux")]
mod config;
#[cfg(target_os = "linux")]
mod relay;
#[cfg(target_os = "linux")]
mod volumes;

/// Exit status for a command line the helper cannot use.
const USAGE_STATUS: i32 = 2;
/// Exit status when a volume cannot be mounted, before the agent starts.
#[cfg(target_os = "linux")]
const MOUNT_FAILED_STATUS: i32 = 125;

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("qontain-guest only runs inside a Linux microVM guest");
    std::process::exit(USAGE_STATUS);
}

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match config::Config::parse(&args) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("qontain-guest: {e}");
            std::process::exit(USAGE_STATUS);
        }
    };
    std::process::exit(run(config));
}

/// Mount the volumes, start the relays and run the agent; its exit status.
#[cfg(target_os = "linux")]
fn run(config: config::Config) -> i32 {
    agent::prepare_signal_forwarding();
    for volume in &config.volumes {
        if let Err(e) = volumes::mount(volume) {
            eprintln!(
                "qontain-guest: cannot mount volume {} at {}: {e}",
                volume.tag, volume.path
            );
            return MOUNT_FAILED_STATUS;
        }
    }
    relay::bring_up_loopback();
    if let Some(port) = config.broker
        && let Err(e) = relay::start_broker_relay(port)
    {
        eprintln!("qontain-guest: cannot listen for the broker: {e}");
    }
    for published in &config.publish {
        if let Err(e) = relay::start_publish_relay(published.vsock_port, published.tcp_port) {
            eprintln!(
                "qontain-guest: cannot listen on vsock port {}: {e}",
                published.vsock_port
            );
        }
    }
    agent::run_agent(&config.command, config.user)
}
