//! Volumes: virtio-fs devices the host shares, mounted by the guest.

use crate::config::Volume;
use std::ffi::CString;
use std::io;

const VIRTIOFS: &std::ffi::CStr = c"virtiofs";

/// Volumes never carry setuid programs or device nodes into the guest.
fn mount_flags(read_only: bool) -> libc::c_ulong {
    let read_only = if read_only { libc::MS_RDONLY } else { 0 };
    libc::MS_NOSUID | libc::MS_NODEV | read_only
}

/// Mount `volume`'s virtio-fs device at its path, creating the path.
pub fn mount(volume: &Volume) -> io::Result<()> {
    std::fs::create_dir_all(&volume.path)?;
    let source = CString::new(volume.tag.as_str())?;
    let target = CString::new(volume.path.as_str())?;
    // SAFETY: every pointer is a NUL-terminated string that outlives the
    // call, and virtio-fs takes no mount data, so null is valid for it.
    let ret = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            VIRTIOFS.as_ptr(),
            mount_flags(volume.read_only),
            std::ptr::null(),
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
