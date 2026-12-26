//! Named pipe endpoints.
//!
//! The service creates the pipe with an explicit ACL. Interactive users may
//! exchange data but may not create further instances, so they cannot pose as
//! the service. The interface checks the owner of the pipe before using it.

use std::ffi::c_void;
use std::io;

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HANDLE, HLOCAL, LocalFree, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows::core::w;

const PIPE_NAME: &str = r"\\.\pipe\VpnService";

/// Read, write and synchronise, without FILE_CREATE_PIPE_INSTANCE (0x4).
const CLIENT_ACCESS: u32 = 0x0012_019B;

/// A security descriptor allocated by Windows.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an API that allocates with LocalAlloc.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// Creates one pipe instance. `first` makes the call fail if another program
/// has already taken the name.
pub fn create_server(first: bool) -> io::Result<NamedPipeServer> {
    let mut sd = Descriptor(PSECURITY_DESCRIPTOR::default());
    // SYSTEM and administrators: everything. Interactive users: CLIENT_ACCESS.
    // Network logons are denied outright.
    let sddl = w!("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)");
    // SAFETY: constant input string and a valid output pointer.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            SDDL_REVISION_1,
            &mut sd.0,
            None,
        )?;
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `attributes` and the descriptor it points to outlive the call.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .pipe_mode(PipeMode::Byte)
            .max_instances(8)
            .create_with_security_attributes_raw(PIPE_NAME, (&raw mut attributes).cast::<c_void>())
    }
}

/// Connects to the service. Must run inside a tokio runtime.
pub fn connect() -> io::Result<NamedPipeClient> {
    // The service may only learn who we are, not act on our behalf.
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    // SAFETY: constant name, no attributes, no template handle.
    let handle = unsafe {
        CreateFileW(
            w!(r"\\.\pipe\VpnService"),
            CLIENT_ACCESS,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    }?;
    // SAFETY: the handle is a freshly opened overlapped pipe we own.
    let client = unsafe { NamedPipeClient::from_raw_handle(handle.0) }?;
    if !is_owned_by_system(handle)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe does not belong to the service",
        ));
    }
    Ok(client)
}

pub fn is_busy(e: &io::Error) -> bool {
    is(e, ERROR_PIPE_BUSY)
}

/// Nobody has created the pipe: the service is not running.
pub fn is_missing(e: &io::Error) -> bool {
    is(e, ERROR_FILE_NOT_FOUND)
}

/// The code arrives as it is or wrapped into an HRESULT.
fn is(e: &io::Error, code: WIN32_ERROR) -> bool {
    e.raw_os_error()
        .is_some_and(|raw| raw == code.to_hresult().0 || raw == code.0 as i32)
}

/// An ordinary user cannot create objects owned by SYSTEM or administrators.
fn is_owned_by_system(pipe: HANDLE) -> io::Result<bool> {
    let mut owner = PSID::default();
    let mut sd = Descriptor(PSECURITY_DESCRIPTOR::default());
    // SAFETY: valid handle and output pointers; `owner` points into `sd`,
    // which lives until the end of this function.
    unsafe {
        GetSecurityInfo(
            pipe,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd.0),
        )
        .ok()?;
        Ok(IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_and_busy_pipes_are_told_apart() {
        let wrapped = |code: WIN32_ERROR| io::Error::from(windows::core::Error::from(code));
        assert!(is_missing(&wrapped(ERROR_FILE_NOT_FOUND)));
        assert!(!is_missing(&wrapped(ERROR_PIPE_BUSY)));
        assert!(is_busy(&wrapped(ERROR_PIPE_BUSY)));
        assert!(is_missing(&io::Error::from_raw_os_error(2)));
    }
}
