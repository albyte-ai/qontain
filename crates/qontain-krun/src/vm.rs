use crate::ffi;
use anyhow::{Result, bail};
use std::ffi::{CString, c_char};
use std::ptr;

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

pub struct MicroVM {
    ctx_id: u32,
}

impl MicroVM {
    pub fn configure(config: &MicroVMConfig) -> Result<Self> {
        unsafe {
            ffi::krun_set_log_level(0);
        }

        let ctx_id = unsafe { ffi::krun_create_ctx() };
        if ctx_id < 0 {
            bail!("Failed to create krun context (error code: {})", ctx_id);
        }
        let ctx_id = ctx_id as u32;

        let vm = Self { ctx_id };
        vm.set_vm_config(config.vcpus, config.memory_mb)?;
        vm.set_root(&config.root_path)?;
        vm.set_workdir(&config.workdir)?;
        vm.set_port_map(&config.port_map)?;
        vm.set_volumes(&config.volumes)?;

        Ok(vm)
    }

    fn set_vm_config(&self, vcpus: u8, memory_mb: u32) -> Result<()> {
        let ret = unsafe { ffi::krun_set_vm_config(self.ctx_id, vcpus, memory_mb) };
        if ret < 0 {
            bail!("Failed to set VM config (error code: {})", ret);
        }
        tracing::info!(vcpus, memory_mb, "VM config set");
        Ok(())
    }

    fn set_root(&self, root_path: &str) -> Result<()> {
        let path = CString::new(root_path)?;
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
        let path = CString::new(workdir)?;
        let ret = unsafe { ffi::krun_set_workdir(self.ctx_id, path.as_ptr()) };
        if ret < 0 {
            bail!("Failed to set workdir '{}' (error code: {})", workdir, ret);
        }
        Ok(())
    }

    fn set_port_map(&self, ports: &[PortMap]) -> Result<()> {
        if ports.is_empty() {
            let empty: [*const c_char; 1] = [ptr::null()];
            let ret = unsafe { ffi::krun_set_port_map(self.ctx_id, empty.as_ptr()) };
            if ret < 0 {
                bail!("Failed to set empty port map (error code: {})", ret);
            }
            return Ok(());
        }

        let mappings: Vec<CString> = ports
            .iter()
            .map(|p| CString::new(p.to_mapping_string()).unwrap())
            .collect();

        let mut ptrs: Vec<*const c_char> = mappings.iter().map(|s| s.as_ptr()).collect();
        ptrs.push(ptr::null());

        let ret = unsafe { ffi::krun_set_port_map(self.ctx_id, ptrs.as_ptr()) };
        if ret < 0 {
            bail!("Failed to set port map (error code: {})", ret);
        }
        Ok(())
    }

    fn set_volumes(&self, volumes: &[String]) -> Result<()> {
        if volumes.is_empty() {
            return Ok(());
        }

        let c_volumes: Vec<CString> = volumes
            .iter()
            .map(|v| CString::new(v.as_str()).unwrap())
            .collect();

        let mut ptrs: Vec<*const c_char> = c_volumes.iter().map(|s| s.as_ptr()).collect();
        ptrs.push(ptr::null());

        let ret = unsafe { ffi::krun_set_mapped_volumes(self.ctx_id, ptrs.as_ptr()) };
        if ret < 0 {
            bail!("Failed to set mapped volumes (error code: {})", ret);
        }
        Ok(())
    }

    pub fn start(self, config: &MicroVMConfig) -> Result<()> {
        let exec = CString::new(config.exec_path.as_str())?;

        let c_args: Vec<CString> = config
            .args
            .iter()
            .map(|a| CString::new(a.as_str()).unwrap())
            .collect();
        let mut arg_ptrs: Vec<*const c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
        arg_ptrs.push(ptr::null());

        let c_env: Vec<CString> = config
            .env
            .iter()
            .map(|e| CString::new(e.as_str()).unwrap())
            .collect();
        let mut env_ptrs: Vec<*const c_char> = c_env.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(ptr::null());

        let ret = unsafe {
            ffi::krun_set_exec(
                self.ctx_id,
                exec.as_ptr(),
                arg_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
            )
        };
        if ret < 0 {
            bail!(
                "Failed to set exec '{}' (error code: {})",
                config.exec_path,
                ret
            );
        }

        tracing::info!(
            exec = %config.exec_path,
            ports = config.port_map.len(),
            "Starting microVM"
        );

        let ret = unsafe { ffi::krun_start_enter(self.ctx_id) };
        if ret < 0 {
            bail!("MicroVM exited with error code: {}", ret);
        }

        Ok(())
    }

    pub fn shutdown_eventfd(&self) -> Result<i32> {
        let fd = unsafe { ffi::krun_get_shutdown_eventfd(self.ctx_id) };
        if fd < 0 {
            bail!("Failed to get shutdown eventfd (error code: {})", fd);
        }
        Ok(fd)
    }
}

impl Drop for MicroVM {
    fn drop(&mut self) {
        unsafe {
            ffi::krun_free_ctx(self.ctx_id);
        }
    }
}
