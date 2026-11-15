//! The native namespace sandbox (qontain-native), optionally booting a TSI
//! microVM inside it.

use crate::runtime::paths::RuntimePaths;
use crate::runtime::port_forward::PortForwarder;
use crate::runtime::sandbox_registry::{Sandbox, release};
use crate::runtime::{StartConfig, agent_env};
use crate::spec::AgentSpec;
use crate::spec::agent::{PortMapping, VolumeMount};
use crate::state::AgentState;
use anyhow::Result;

use super::DEFAULT_WORKDIR;

/// The most tasks an agent's cgroup allows.
const AGENT_PIDS_MAX: u64 = 256;

pub(crate) async fn start(
    spec: &AgentSpec,
    config: &StartConfig,
    ports: &[PortMapping],
    paths: &RuntimePaths,
    use_vm: bool,
    mut state: AgentState,
) -> Result<(AgentState, Sandbox)> {
    anyhow::ensure!(
        nix::unistd::geteuid().is_root(),
        "the native sandbox and microVMs on Linux need root (cgroups, network \
         namespaces and iptables): run qontain with sudo"
    );
    // Refuse bad limits before pulling the image.
    limits(spec)?;
    let image_store = qontain_oci::ImageStore::new(&paths.images())?;
    let pulled = crate::runtime::image::pull_base(&image_store, &spec.runtime.base).await?;
    let root_path = pulled.rootfs.to_string_lossy().into_owned();
    let broker_url = format!("http://{}", qontain_native::BROKER_VIRTUAL_IP);
    let env = agent_env::with_image_env(
        pulled.env,
        agent_env::agent_env_for(
            &config.env,
            spec,
            config.broker.as_ref().map(|b| agent_env::BrokerEnv {
                url: &broker_url,
                token: b.token.as_deref(),
            }),
        ),
    );
    let volumes = spec
        .volumes
        .iter()
        .map(|v| VolumeMount::parse(v))
        .collect::<Result<Vec<_>>>()?;
    let pairs: Vec<(u16, u16)> = ports.iter().map(PortMapping::pair).collect();
    let native_config = sandbox_config(spec, config, root_path, env, &volumes, &pairs, use_vm)?;

    // Forks, waits on pipes and runs ip/iptables, so not on an async
    // worker; and the sandbox's PR_SET_PDEATHSIG is tied to the forking
    // thread, so not on a short-lived blocking-pool thread either.
    let container = crate::runtime::spawner::on_spawner(move || {
        qontain_native::NativeContainer::start(&native_config)
    })
    .await??;
    let workload = (
        container.workload_host_uid(),
        container
            .id_map()
            .host_id(qontain_native::namespace::DEFAULT_WORKLOAD_ID),
    );
    let pid = container.pid;
    let cgroup = container.cgroup.path().to_string_lossy().into_owned();
    let container_ip = container.container_ip().to_string();
    let mut sandbox = Sandbox::new(container);
    // The workload's host uid comes from the sandbox's slot, so it is only
    // known now; nothing has been published or registered yet.
    if let Err(e) = check_writable_volumes(&volumes, workload.0, workload.1) {
        release(sandbox).await;
        return Err(e);
    }
    let published = match container_ip.parse() {
        Ok(ip) => PortForwarder::start(ip, &pairs).await,
        Err(e) => Err(anyhow::anyhow!("sandbox address {container_ip}: {e}")),
    };
    match published {
        Ok(published) => sandbox.hold(published),
        Err(e) => {
            release(sandbox).await;
            return Err(e);
        }
    }

    state.id = pid.to_string();
    state.pid = pid;
    state.pid_start_time = crate::runtime::process::ProcessIdentity::capture(pid).start_time;
    state.isolation = if use_vm {
        super::RECORDED_MICROVM
    } else {
        super::RECORDED_NATIVE
    }
    .to_string();
    state.cgroup_path = Some(cgroup);
    state.container_ip = Some(container_ip);
    tracing::info!(agent = %config.name, pid, "Agent started natively");
    Ok((state, sandbox))
}

/// The memory and CPUs a spec asks for: a microVM gets whole vCPUs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Limits {
    pub memory_mb: u32,
    pub cpus: f32,
}

pub(super) fn limits(spec: &AgentSpec) -> Result<Limits> {
    use crate::runtime::isolation::IsolationBackend;
    Ok(match IsolationBackend::from_spec(spec)? {
        IsolationBackend::MicroVM(vm) => Limits {
            memory_mb: vm.memory_mb,
            cpus: vm.vcpus as f32,
        },
        IsolationBackend::Container(c) => Limits {
            memory_mb: c.memory_mb,
            cpus: c.cpus,
        },
    })
}

/// The sandbox an agent runs in: its limits from the spec (a microVM's
/// cgroup also holds its VMM), and only the spec's `direct` hosts reachable
/// without the broker.
pub(super) fn sandbox_config(
    spec: &AgentSpec,
    config: &StartConfig,
    root_path: String,
    env: Vec<String>,
    volumes: &[VolumeMount],
    ports: &[(u16, u16)],
    use_vm: bool,
) -> Result<qontain_native::NativeContainerConfig> {
    let Limits { memory_mb, cpus } = limits(spec)?;
    let vmm = vmm_launch(use_vm, &root_path, spec, memory_mb, &env, ports)?;
    Ok(qontain_native::NativeContainerConfig {
        name: config.name.clone(),
        root_path,
        entrypoint: spec.entrypoint.clone(),
        args: vec![],
        env,
        workdir: spec
            .workdir
            .clone()
            .unwrap_or_else(|| DEFAULT_WORKDIR.to_string()),
        memory_bytes: super::sandbox_memory_bytes(memory_mb, vmm.is_some()),
        cpu_millicores: (cpus * super::MILLICORES_PER_CPU as f32) as u32,
        pids_max: AGENT_PIDS_MAX,
        ports: ports.to_vec(),
        volumes: volumes
            .iter()
            .map(|v| (v.host.clone(), v.container.clone(), v.read_only))
            .collect(),
        allowed_outbound: spec.permissions.network.direct.clone(),
        broker_port: config.broker.as_ref().map(|b| b.port),
        vmm,
    })
}

#[cfg(krun_sandbox)]
fn vmm_launch(
    use_vm: bool,
    root_path: &str,
    spec: &AgentSpec,
    memory_mb: u32,
    env: &[String],
    ports: &[(u16, u16)],
) -> Result<Option<qontain_native::VmmLaunch>> {
    if !use_vm {
        return Ok(None);
    }
    let launch = crate::runtime::microvm::VmLaunch {
        vcpus: (spec.runtime.resources.cpus.ceil() as u8).max(1),
        memory_mb,
        root_path: root_path.to_string(),
        workdir: spec
            .workdir
            .clone()
            .unwrap_or_else(|| DEFAULT_WORKDIR.to_string()),
        exec_path: spec.entrypoint.clone(),
        args: vec![],
        env: env.to_vec(),
        ports: ports.iter().map(|&(_, guest)| guest).collect(),
        volumes: vec![],
        vsock_ports: None,
        shares: vec![],
        sandbox: false,
        writable: vec![],
    };
    launch.into_vmm().map(Some)
}

#[cfg(not(krun_sandbox))]
fn vmm_launch(
    use_vm: bool,
    _root_path: &str,
    _spec: &AgentSpec,
    _memory_mb: u32,
    _env: &[String],
    _ports: &[(u16, u16)],
) -> Result<Option<qontain_native::VmmLaunch>> {
    anyhow::ensure!(!use_vm, "this build has no microVM support");
    Ok(None)
}

/// How the sandbox's workload can use a host directory, by its mode bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VolumeAccess {
    Writable,
    /// Writable only because anyone on the host may write it.
    WorldWritable,
    Denied,
}

fn volume_access(meta: &std::fs::Metadata, uid: u32, gid: Option<u32>) -> VolumeAccess {
    use std::os::unix::fs::MetadataExt;
    let mode = meta.mode();
    // Writing into a directory also needs search permission.
    let allows = |write: u32, exec: u32| mode & write != 0 && mode & exec != 0;
    if meta.uid() == uid {
        if allows(0o200, 0o100) {
            return VolumeAccess::Writable;
        }
    } else if Some(meta.gid()) == gid {
        if allows(0o020, 0o010) {
            return VolumeAccess::Writable;
        }
    } else if allows(0o002, 0o001) {
        return VolumeAccess::WorldWritable;
    }
    VolumeAccess::Denied
}

/// Fail a start whose read-write volumes the workload cannot write: it
/// runs as an unprivileged host uid of its own, and qontain never changes
/// the ownership of the user's directories for it.
/// The vsock VMM runs the same way, so it shares this check.
pub(super) fn check_writable_volumes(
    volumes: &[VolumeMount],
    uid: u32,
    gid: Option<u32>,
) -> Result<()> {
    for volume in volumes.iter().filter(|v| !v.read_only) {
        let meta = std::fs::metadata(&volume.host)
            .map_err(|e| anyhow::anyhow!("volume {}: {e}", volume.host))?;
        if !meta.is_dir() || has_access_acl(&volume.host) {
            // An ACL is the operator's grant; mode bits alone cannot judge it.
            continue;
        }
        match volume_access(&meta, uid, gid) {
            VolumeAccess::Writable => {}
            VolumeAccess::WorldWritable => eprintln!(
                "warning: volume {} is writable by the agent only because it is world-writable",
                volume.host
            ),
            VolumeAccess::Denied => anyhow::bail!(
                "volume {} is mounted read-write but the agent cannot write it: the agent runs \
                 as host uid {uid}, a per-sandbox id that changes between runs. Grant that uid \
                 write access (e.g. setfacl -m u:{uid}:rwx {}), make the directory \
                 world-writable, or mount it :ro",
                volume.host,
                volume.host
            ),
        }
    }
    Ok(())
}

/// Whether `path` carries a POSIX access ACL (as `setfacl -m` adds).
fn has_access_acl(path: &str) -> bool {
    let (Ok(path), Ok(name)) = (
        std::ffi::CString::new(path),
        std::ffi::CString::new("system.posix_acl_access"),
    ) else {
        return false;
    };
    // SAFETY: both are NUL-terminated; a null buffer of size 0 only asks
    // for the attribute's size.
    unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) >= 0 }
}

#[cfg(test)]
mod tests;
