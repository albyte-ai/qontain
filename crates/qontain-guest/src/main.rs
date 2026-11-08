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

/// Guest-side broker address; the runtime points QONTAIN_BROKER here.
#[cfg(target_os = "linux")]
const BROKER_GUEST_PORT: u16 = 9118;
/// The agent's uid and gid unless `--user` says otherwise.
#[cfg(target_os = "linux")]
const DEFAULT_AGENT_ID: u32 = 1000;
/// Concurrent connections each relay carries; more are refused, so a
/// connection flood cannot exhaust the guest's threads.
#[cfg(target_os = "linux")]
const MAX_RELAY_CONNECTIONS: usize = 64;

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("qontain-guest only runs inside a Linux microVM guest");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match linux::Config::parse(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("qontain-guest: {e}");
            std::process::exit(2);
        }
    };
    std::process::exit(linux::run(config));
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{BROKER_GUEST_PORT, DEFAULT_AGENT_ID, MAX_RELAY_CONNECTIONS};
    use std::io;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    pub struct Config {
        broker: Option<u32>,
        publish: Vec<(u32, u16)>,
        mounts: Vec<(String, String, bool)>,
        user: (u32, u32),
        command: Vec<String>,
    }

    impl Config {
        pub fn parse(args: &[String]) -> Result<Self, String> {
            let mut config = Config {
                broker: None,
                publish: Vec::new(),
                mounts: Vec::new(),
                user: (DEFAULT_AGENT_ID, DEFAULT_AGENT_ID),
                command: Vec::new(),
            };
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--exec" => {
                        config.command = args[i + 1..].to_vec();
                        break;
                    }
                    "--broker" => {
                        let value = args.get(i + 1).ok_or("--broker needs a vsock port")?;
                        config.broker = Some(
                            value
                                .parse()
                                .map_err(|_| format!("bad vsock port {value:?}"))?,
                        );
                        i += 2;
                    }
                    "--publish" => {
                        let value = args
                            .get(i + 1)
                            .ok_or("--publish needs VSOCK_PORT:TCP_PORT")?;
                        let (vsock, tcp) = value
                            .split_once(':')
                            .ok_or(format!("bad --publish {value:?}"))?;
                        config.publish.push((
                            vsock
                                .parse()
                                .map_err(|_| format!("bad vsock port {vsock:?}"))?,
                            tcp.parse().map_err(|_| format!("bad tcp port {tcp:?}"))?,
                        ));
                        i += 2;
                    }
                    "--mount" => {
                        let value = args.get(i + 1).ok_or("--mount needs TAG:PATH[:ro]")?;
                        let mut parts = value.splitn(3, ':');
                        let (Some(tag), Some(path)) = (parts.next(), parts.next()) else {
                            return Err(format!("bad --mount {value:?}"));
                        };
                        let read_only = match parts.next() {
                            None => false,
                            Some("ro") => true,
                            Some(other) => return Err(format!("bad mount mode {other:?}")),
                        };
                        config
                            .mounts
                            .push((tag.to_string(), path.to_string(), read_only));
                        i += 2;
                    }
                    "--user" => {
                        let value = args.get(i + 1).ok_or("--user needs UID:GID")?;
                        let parsed = value
                            .split_once(':')
                            .and_then(|(uid, gid)| Some((uid.parse().ok()?, gid.parse().ok()?)));
                        config.user = match parsed {
                            Some((0, _)) | Some((_, 0)) => {
                                return Err("the agent cannot run as root".into());
                            }
                            Some(ids) => ids,
                            None => return Err(format!("bad --user {value:?}")),
                        };
                        i += 2;
                    }
                    other => return Err(format!("unexpected argument {other:?}")),
                }
            }
            if config.command.is_empty() {
                return Err("missing `--exec CMD`".into());
            }
            Ok(config)
        }
    }

    pub fn run(config: Config) -> i32 {
        prepare_signal_forwarding();
        for (tag, path, read_only) in &config.mounts {
            if let Err(e) = mount_virtiofs(tag, path, *read_only) {
                eprintln!("qontain-guest: cannot mount volume {tag} at {path}: {e}");
                return 125;
            }
        }
        bring_up_loopback();
        if let Some(port) = config.broker {
            match TcpListener::bind((Ipv4Addr::LOCALHOST, BROKER_GUEST_PORT)) {
                Ok(listener) => {
                    std::thread::spawn(move || broker_relay(listener, port));
                }
                Err(e) => eprintln!("qontain-guest: cannot listen for the broker: {e}"),
            }
        }
        for (vsock_port, tcp_port) in config.publish {
            match vsock_listen(vsock_port) {
                Ok(listener) => {
                    std::thread::spawn(move || publish_relay(listener, tcp_port));
                }
                Err(e) => eprintln!("qontain-guest: cannot listen on vsock port {vsock_port}: {e}"),
            }
        }
        run_command(&config.command, config.user)
    }

    /// Counts a relay's open connections.
    #[derive(Clone)]
    struct ConnectionLimit {
        open: Arc<AtomicUsize>,
        max: usize,
    }

    /// Held while a connection is open.
    struct ConnectionSlot(Arc<AtomicUsize>);

    impl ConnectionLimit {
        fn new(max: usize) -> Self {
            Self {
                open: Arc::new(AtomicUsize::new(0)),
                max,
            }
        }

        fn try_acquire(&self) -> Option<ConnectionSlot> {
            // The slot's Drop gives the count back, also when over the cap.
            let slot = ConnectionSlot(self.open.clone());
            (self.open.fetch_add(1, Ordering::AcqRel) < self.max).then_some(slot)
        }
    }

    impl Drop for ConnectionSlot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn broker_relay(listener: TcpListener, vsock_port: u32) {
        let limit = ConnectionLimit::new(MAX_RELAY_CONNECTIONS);
        for inbound in listener.incoming().flatten() {
            // Refused connections are closed by dropping them.
            let Some(slot) = limit.try_acquire() else {
                continue;
            };
            std::thread::spawn(move || {
                let _slot = slot;
                match vsock_connect(vsock_port) {
                    Ok(outbound) => relay(inbound, outbound),
                    Err(e) => eprintln!("qontain-guest: broker unreachable over vsock: {e}"),
                }
            });
        }
    }

    fn publish_relay(listener: UnixStream, tcp_port: u16) {
        let limit = ConnectionLimit::new(MAX_RELAY_CONNECTIONS);
        loop {
            let fd = unsafe {
                libc::accept4(
                    raw(&listener),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            if fd < 0 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            let inbound = unsafe { UnixStream::from_raw_fd(fd) };
            let Some(slot) = limit.try_acquire() else {
                continue;
            };
            std::thread::spawn(move || {
                let _slot = slot;
                match TcpStream::connect((Ipv4Addr::LOCALHOST, tcp_port)) {
                    Ok(outbound) => relay(outbound, inbound),
                    Err(e) => {
                        eprintln!("qontain-guest: nothing listening on 127.0.0.1:{tcp_port}: {e}")
                    }
                }
            });
        }
    }

    /// Copy both ways until either side closes.
    fn relay(tcp: TcpStream, vsock: UnixStream) {
        let (Ok(mut tcp_read), Ok(mut vsock_read)) = (tcp.try_clone(), vsock.try_clone()) else {
            return;
        };
        let (mut tcp_write, mut vsock_write) = (tcp, vsock);
        let up = std::thread::spawn(move || {
            let _ = io::copy(&mut tcp_read, &mut vsock_write);
            let _ = vsock_write.shutdown(std::net::Shutdown::Write);
        });
        let _ = io::copy(&mut vsock_read, &mut tcp_write);
        let _ = tcp_write.shutdown(std::net::Shutdown::Write);
        let _ = up.join();
    }

    fn raw(stream: &UnixStream) -> libc::c_int {
        use std::os::fd::AsRawFd;
        stream.as_raw_fd()
    }

    fn vsock_socket() -> io::Result<OwnedFd> {
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn vsock_addr(cid: u32, port: u32) -> libc::sockaddr_vm {
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = cid;
        addr.svm_port = port;
        addr
    }

    // Vsock sockets are stream sockets, so UnixStream's read/write/shutdown
    // work on them unchanged.
    fn vsock_connect(port: u32) -> io::Result<UnixStream> {
        let socket = vsock_socket()?;
        let addr = vsock_addr(libc::VMADDR_CID_HOST, port);
        let ret = unsafe {
            libc::connect(
                std::os::fd::AsRawFd::as_raw_fd(&socket),
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(UnixStream::from(socket))
    }

    fn vsock_listen(port: u32) -> io::Result<UnixStream> {
        let socket = vsock_socket()?;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&socket);
        let addr = vsock_addr(libc::VMADDR_CID_ANY, port);
        let bound = unsafe {
            libc::bind(
                fd,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if bound < 0 || unsafe { libc::listen(fd, 64) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(UnixStream::from(socket))
    }

    /// Volumes never carry setuid programs or device nodes into the guest.
    pub(super) fn volume_mount_flags(read_only: bool) -> libc::c_ulong {
        let read_only = if read_only { libc::MS_RDONLY } else { 0 };
        libc::MS_NOSUID | libc::MS_NODEV | read_only
    }

    fn mount_virtiofs(tag: &str, path: &str, read_only: bool) -> io::Result<()> {
        std::fs::create_dir_all(path)?;
        let (source, target, fstype) = (
            std::ffi::CString::new(tag)?,
            std::ffi::CString::new(path)?,
            c"virtiofs",
        );
        let flags = volume_mount_flags(read_only);
        let ret = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                flags,
                std::ptr::null(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The guest may boot with `lo` down; the relays listen on 127.0.0.1.
    fn bring_up_loopback() {
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if fd < 0 {
                return;
            }
            let mut req: libc::ifreq = std::mem::zeroed();
            for (dst, src) in req.ifr_name.iter_mut().zip(b"lo\0") {
                *dst = *src as libc::c_char;
            }
            if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut req) == 0 {
                req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
                libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &req);
            }
            libc::close(fd);
        }
    }

    static CHILD: AtomicI32 = AtomicI32::new(0);

    extern "C" fn forward(signal: libc::c_int) {
        let pid = CHILD.load(Ordering::Relaxed);
        if pid > 0 {
            unsafe { libc::kill(pid, signal) };
        }
    }

    const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];

    fn stop_signal_set() -> libc::sigset_t {
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for signal in STOP_SIGNALS {
                libc::sigaddset(&mut set, signal);
            }
            set
        }
    }

    /// Install the forwarding handlers with the stop signals blocked. Call
    /// before starting any thread: threads inherit the mask, so once
    /// `run_command` unblocks them on the main thread, a stop signal can
    /// only land there, after the agent's pid is known.
    pub fn prepare_signal_forwarding() {
        let set = stop_signal_set();
        unsafe {
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            for signal in STOP_SIGNALS {
                libc::signal(signal, forward as *const () as libc::sighandler_t);
            }
        }
    }

    /// Become `uid`:`gid` with no supplementary groups, never to gain
    /// privileges again: no_new_privs makes execve ignore setuid bits and
    /// file capabilities, so a setuid program in the image cannot hand the
    /// agent the guest's root back. Runs in the forked child before exec,
    /// so only async-signal-safe calls.
    fn drop_privileges(uid: u32, gid: u32) -> io::Result<()> {
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(gid, gid, gid) != 0
                || libc::setresuid(uid, uid, uid) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::getuid() != uid || libc::geteuid() != uid {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
        }
        Ok(())
    }

    /// Run the agent unprivileged, forwarding stop signals, and return its
    /// exit status. std resets the child's signal mask before exec.
    fn run_command(command: &[String], (uid, gid): (u32, u32)) -> i32 {
        let mut agent = std::process::Command::new(&command[0]);
        agent.args(&command[1..]);
        unsafe { agent.pre_exec(move || drop_privileges(uid, gid)) };
        let spawned = agent.spawn();
        if let Ok(child) = &spawned {
            CHILD.store(child.id() as i32, Ordering::Relaxed);
        }
        let set = stop_signal_set();
        unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) };
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "qontain-guest: cannot run {:?} as {uid}:{gid}: {e}",
                    command[0]
                );
                return 127;
            }
        };
        match child.wait() {
            Ok(status) => {
                use std::os::unix::process::ExitStatusExt;
                status
                    .code()
                    .or_else(|| status.signal().map(|s| 128 + s))
                    .unwrap_or(1)
            }
            Err(_) => 1,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::Config;

        fn args(list: &[&str]) -> Vec<String> {
            list.iter().map(|s| s.to_string()).collect()
        }

        #[test]
        fn parses_broker_publish_and_command() {
            let c = Config::parse(&args(&[
                "--broker",
                "1024",
                "--publish",
                "2001:8080",
                "--exec",
                "/app/agent.py",
                "-v",
            ]))
            .unwrap();
            assert_eq!(c.broker, Some(1024));
            assert_eq!(c.publish, vec![(2001, 8080)]);
            assert_eq!(c.command, args(&["/app/agent.py", "-v"]));
        }

        #[test]
        fn parses_mounts() {
            let c = Config::parse(&args(&[
                "--mount",
                "qontain0:/app:ro",
                "--mount",
                "qontain1:/data",
                "--exec",
                "a",
            ]))
            .unwrap();
            assert_eq!(
                c.mounts,
                vec![
                    ("qontain0".into(), "/app".into(), true),
                    ("qontain1".into(), "/data".into(), false)
                ]
            );
            assert!(Config::parse(&args(&["--mount", "x", "--exec", "a"])).is_err());
            assert!(Config::parse(&args(&["--mount", "x:/p:rw2", "--exec", "a"])).is_err());
        }

        #[test]
        fn rejects_missing_command_and_bad_ports() {
            assert!(Config::parse(&args(&["--broker", "1"])).is_err());
            assert!(Config::parse(&args(&["--publish", "x:1", "--exec", "a"])).is_err());
            assert!(Config::parse(&args(&["--bogus", "--exec", "a"])).is_err());
        }

        #[test]
        fn the_agent_is_unprivileged_by_default_and_never_root() {
            let c = Config::parse(&args(&["--exec", "a"])).unwrap();
            assert_eq!(c.user, (1000, 1000));
            let c = Config::parse(&args(&["--user", "2000:3000", "--exec", "a"])).unwrap();
            assert_eq!(c.user, (2000, 3000));
            for bad in ["0:0", "0:1000", "1000:0", "x:1", "1000"] {
                assert!(
                    Config::parse(&args(&["--user", bad, "--exec", "a"])).is_err(),
                    "{bad}"
                );
            }
        }

        #[test]
        fn relays_refuse_connections_beyond_the_cap() {
            let limit = super::ConnectionLimit::new(2);
            let a = limit.try_acquire().unwrap();
            let _b = limit.try_acquire().unwrap();
            assert!(limit.try_acquire().is_none());
            drop(a);
            assert!(limit.try_acquire().is_some());
        }

        #[test]
        fn volumes_are_nosuid_and_nodev_and_read_only_when_asked() {
            let flags = super::volume_mount_flags(true);
            assert_ne!(flags & libc::MS_RDONLY, 0);
            for flags in [flags, super::volume_mount_flags(false)] {
                assert_ne!(flags & libc::MS_NOSUID, 0);
                assert_ne!(flags & libc::MS_NODEV, 0);
            }
            assert_eq!(super::volume_mount_flags(false) & libc::MS_RDONLY, 0);
        }

        /// The agent never starts with the guest helper's privileges, and
        /// cannot regain them: if they cannot be dropped, it does not run
        /// at all.
        #[test]
        fn the_agent_runs_without_groups_as_its_uid_or_not_at_all() {
            let check = args(&[
                "/bin/sh",
                "-c",
                "test \"$(id -u):$(id -g)\" = 1000:1000 && test \"$(id -G)\" = 1000 \
                 && grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status",
            ]);
            let code = super::run_command(&check, (1000, 1000));
            if unsafe { libc::geteuid() } == 0 {
                assert_eq!(code, 0, "agent kept root's identity or groups");
            } else {
                assert_eq!(code, 127, "ran without dropping privileges");
            }
        }
    }
}
