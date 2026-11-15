//! A libkrun microVM: configured from a [`MicroVMConfig`], then entered.

use crate::ffi;
use anyhow::{Result, anyhow, bail};
use std::ffi::{CString, c_char};
use std::ptr;

/// libkrun's log level for "off".
const LOG_LEVEL_OFF: u32 = 0;
/// `krun_add_vsock` features: none, so no TSI socket redirection.
const NO_TSI_FEATURES: u32 = 0;

/// `value` as a C string, refusing an interior NUL: agent supplied strings
/// must fail loudly, not panic or be cut short.
fn cstring(value: &str, what: &str) -> Result<CString> {
    CString::new(value).map_err(|_| anyhow!("{what} contains a NUL byte: {value:?}"))
}

/// Convert argv, envp or path-list entries, refusing interior NULs: agent
/// supplied strings must fail loudly, not panic or vanish.
fn cstrings(items: &[String], what: &str) -> Result<Vec<CString>> {
    items.iter().map(|item| cstring(item, what)).collect()
}

/// A NULL-terminated array of pointers into `items`, which must outlive it.
fn pointer_array(items: &[CString]) -> Vec<*const c_char> {
    items
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(ptr::null()))
        .collect()
}

#[derive(Debug, Clone)]
pub struct MicroVMConfig {
    pub vcpus: u8,
    pub memory_mb: u32,
    pub root_path: String,
    pub workdir: String,
    pub exec_path: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub port_map: Vec<PortMap>,
    pub volumes: Vec<String>,
    pub network: Network,
    /// Host directories exposed as extra virtio-fs devices, by tag; the
    /// guest mounts them itself.
    pub shares: Vec<(String, String)>,
}

/// How the guest reaches anything outside itself. There is deliberately no
/// default: TSI hands the guest the VMM's own network access, so a caller
/// has to ask for it.
#[derive(Debug, Clone)]
pub enum Network {
    /// Guest sockets are made by the VMM on the host (TSI). Only safe
    /// inside a sandbox that restricts the VMM's network.
    Tsi,
    /// No network device and no TSI: the guest has no IP path anywhere.
    /// Only these vsock ports exist.
    VsockOnly(Vec<VsockPort>),
}

/// A guest vsock port wired to a Unix socket on the host.
#[derive(Debug, Clone)]
pub struct VsockPort {
    pub port: u32,
    pub host_socket: String,
    /// true: the host connects in (libkrun listens on `host_socket`).
    /// false: the guest connects out to a listener at `host_socket`.
    pub host_connects: bool,
}

#[derive(Debug, Clone)]
pub struct PortMap {
    pub host_port: u16,
    pub guest_port: u16,
}

impl PortMap {
    fn to_mapping_string(&self) -> String {
        format!("{}:{}", self.host_port, self.guest_port)
    }
}

/// The guest program, converted when the VM is configured.
struct GuestExec {
    path: CString,
    args: Vec<CString>,
    env: Vec<CString>,
    port_count: usize,
}

pub struct MicroVM {
    ctx_id: u32,
    exec: GuestExec,
}

impl MicroVM {
    pub fn configure(config: &MicroVMConfig) -> Result<Self> {
        // Validate agent-supplied strings before creating any context.
        let exec = GuestExec {
            path: cstring(&config.exec_path, "exec path")?,
            args: cstrings(&config.args, "argument")?,
            env: cstrings(&config.env, "environment entry")?,
            port_count: config.port_map.len(),
        };
        // SAFETY: takes no pointers; only sets libkrun's global log level.
        unsafe {
            ffi::krun_set_log_level(LOG_LEVEL_OFF);
        }
        request_guest_amx_permission();

        // SAFETY: takes no arguments; a negative result is checked below.
        let ctx_id = unsafe { ffi::krun_create_ctx() };
        if ctx_id < 0 {
            bail!("Failed to create krun context (error code: {})", ctx_id);
        }
        // Freed by Drop if any step below fails.
        let vm = Self {
            ctx_id: ctx_id as u32,
            exec,
        };
        vm.set_vm_config(config.vcpus, config.memory_mb)?;
        vm.set_root(&config.root_path)?;
        vm.set_workdir(&config.workdir)?;
        match &config.network {
            Network::Tsi => vm.set_port_map(&config.port_map)?,
            Network::VsockOnly(ports) => vm.set_vsock_only(ports)?,
        }
        vm.set_volumes(&config.volumes)?;
        for (tag, path) in &config.shares {
            vm.add_share(tag, path)?;
        }

        Ok(vm)
    }

    fn set_vm_config(&self, vcpus: u8, memory_mb: u32) -> Result<()> {
        // SAFETY: `ctx_id` is a context this MicroVM created and has not freed.
        let ret = unsafe { ffi::krun_set_vm_config(self.ctx_id, vcpus, memory_mb) };
        if ret < 0 {
            bail!("Failed to set VM config (error code: {})", ret);
        }
        tracing::info!(vcpus, memory_mb, "VM config set");
        Ok(())
    }

    fn set_root(&self, root_path: &str) -> Result<()> {
        let path = cstring(root_path, "root path")?;
        // SAFETY: `ctx_id` is a live context this MicroVM owns, and every pointer
        // is a NUL-terminated string (or NULL-terminated array of them) that
        // outlives the call; libkrun copies what it keeps.
        let ret = unsafe { ffi::krun_set_root(self.ctx_id, path.as_ptr()) };
        if ret < 0 {
            bail!(
                "Failed to set root path '{}' (error code: {})",
                root_path,
                ret
            );
        }
        Ok(())
    }

    fn set_workdir(&self, workdir: &str) -> Result<()> {
        let path = cstring(workdir, "workdir")?;
        // SAFETY: `ctx_id` is a live context this MicroVM owns, and every pointer
        // is a NUL-terminated string (or NULL-terminated array of them) that
        // outlives the call; libkrun copies what it keeps.
        let ret = unsafe { ffi::krun_set_workdir(self.ctx_id, path.as_ptr()) };
        if ret < 0 {
            bail!("Failed to set workdir '{}' (error code: {})", workdir, ret);
        }
        Ok(())
    }

    fn set_port_map(&self, ports: &[PortMap]) -> Result<()> {
        let mappings: Vec<String> = ports.iter().map(PortMap::to_mapping_string).collect();
        let mappings = cstrings(&mappings, "port mapping")?;
        let ptrs = pointer_array(&mappings);
        // SAFETY: `ctx_id` is a live context this MicroVM owns, and every pointer
        // is a NUL-terminated string (or NULL-terminated array of them) that
        // outlives the call; libkrun copies what it keeps.
        let ret = unsafe { ffi::krun_set_port_map(self.ctx_id, ptrs.as_ptr()) };
        if ret < 0 {
            bail!("Failed to set port map (error code: {})", ret);
        }
        Ok(())
    }

    fn set_vsock_only(&self, ports: &[VsockPort]) -> Result<()> {
        // SAFETY: `ctx_id` is a context this MicroVM created and has not freed.
        let ret = unsafe { ffi::krun_disable_implicit_vsock(self.ctx_id) };
        if ret < 0 {
            bail!("Failed to disable implicit vsock (error code: {})", ret);
        }
        // SAFETY: `ctx_id` is a context this MicroVM created and has not freed.
        let ret = unsafe { ffi::krun_add_vsock(self.ctx_id, NO_TSI_FEATURES) };
        if ret < 0 {
            bail!("Failed to add vsock without TSI (error code: {})", ret);
        }
        for p in ports {
            let path = cstring(&p.host_socket, "vsock socket path")?;
            // SAFETY: as for the other setters: a live context and a
            // NUL-terminated path that outlives the call.
            let ret = unsafe {
                ffi::krun_add_vsock_port2(self.ctx_id, p.port, path.as_ptr(), p.host_connects)
            };
            if ret < 0 {
                bail!(
                    "Failed to map vsock port {} to {} (error code: {})",
                    p.port,
                    p.host_socket,
                    ret
                );
            }
        }
        Ok(())
    }

    fn add_share(&self, tag: &str, path: &str) -> Result<()> {
        let (c_tag, c_path) = (cstring(tag, "share tag")?, cstring(path, "share path")?);
        // SAFETY: `ctx_id` is a live context this MicroVM owns, and every pointer
        // is a NUL-terminated string (or NULL-terminated array of them) that
        // outlives the call; libkrun copies what it keeps.
        let ret = unsafe { ffi::krun_add_virtiofs(self.ctx_id, c_tag.as_ptr(), c_path.as_ptr()) };
        if ret < 0 {
            bail!(
                "Failed to share {} as virtio-fs tag {} (error code: {})",
                path,
                tag,
                ret
            );
        }
        Ok(())
    }

    fn set_volumes(&self, volumes: &[String]) -> Result<()> {
        if volumes.is_empty() {
            return Ok(());
        }
        let c_volumes = cstrings(volumes, "volume")?;
        let ptrs = pointer_array(&c_volumes);
        // SAFETY: `ctx_id` is a live context this MicroVM owns, and every pointer
        // is a NUL-terminated string (or NULL-terminated array of them) that
        // outlives the call; libkrun copies what it keeps.
        let ret = unsafe { ffi::krun_set_mapped_volumes(self.ctx_id, ptrs.as_ptr()) };
        if ret < 0 {
            bail!("Failed to set mapped volumes (error code: {})", ret);
        }
        Ok(())
    }

    /// Boot the guest running the program given to `configure`. Only
    /// returns on failure; on success libkrun exits the process with the
    /// guest's status.
    pub fn run(self) -> Result<()> {
        let exec = &self.exec;
        let (argv, envp) = (pointer_array(&exec.args), pointer_array(&exec.env));
        // SAFETY: `ctx_id` is a live context this MicroVM owns, and every pointer
        // is a NUL-terminated string (or NULL-terminated array of them) that
        // outlives the call; libkrun copies what it keeps.
        let ret = unsafe {
            ffi::krun_set_exec(
                self.ctx_id,
                exec.path.as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
            )
        };
        if ret < 0 {
            bail!("Failed to set exec {:?} (error code: {})", exec.path, ret);
        }
        tracing::info!(exec = ?exec.path, ports = exec.port_count, "Starting microVM");
        // SAFETY: `ctx_id` is a fully configured context this MicroVM owns;
        // on success libkrun does not return but exits the process.
        let ret = unsafe { ffi::krun_start_enter(self.ctx_id) };
        if ret < 0 {
            bail!("MicroVM exited with error code: {}", ret);
        }
        Ok(())
    }

    pub fn shutdown_eventfd(&self) -> Result<i32> {
        // SAFETY: `ctx_id` is a context this MicroVM created and has not freed.
        let fd = unsafe { ffi::krun_get_shutdown_eventfd(self.ctx_id) };
        if fd < 0 {
            bail!("Failed to get shutdown eventfd (error code: {})", fd);
        }
        Ok(fd)
    }
}

/// libkrun advertises AMX to the guest, but KVM only lets a guest enable
/// AMX tile state if the VMM process requested permission first. Without it
/// the guest kernel takes a #GP in fpu__init_cpu_xstate and panics during
/// boot on AMX-capable hosts (Sapphire Rapids and later).
#[cfg(target_arch = "x86_64")]
fn request_guest_amx_permission() {
    const ARCH_REQ_XCOMP_GUEST_PERM: libc::c_long = 0x1025;
    const XFEATURE_XTILEDATA: libc::c_long = 18;
    // SAFETY: arch_prctl with ARCH_REQ_XCOMP_GUEST_PERM takes an integer
    // feature number, no pointers; failure is reported, not undefined.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_arch_prctl,
            ARCH_REQ_XCOMP_GUEST_PERM,
            XFEATURE_XTILEDATA,
        )
    };
    if ret != 0 {
        tracing::debug!(
            error = %std::io::Error::last_os_error(),
            "guest AMX permission not granted (expected on CPUs without AMX)"
        );
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn request_guest_amx_permission() {}

impl Drop for MicroVM {
    fn drop(&mut self) {
        // SAFETY: `ctx_id` is a context this MicroVM created and has not freed, and
        // is never used after this.
        unsafe {
            ffi::krun_free_ctx(self.ctx_id);
        }
    }
}

#[cfg(test)]
mod tests;
