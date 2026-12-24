//! Windows specifics used by the service. Nothing here runs by itself: every
//! function that changes the system is called by the service explicitly.

pub mod etw;
pub mod firewall;
pub mod library;
pub mod netif;
pub mod owner;
pub mod process;
pub mod storage;
pub mod tun;
pub mod wfp;

/// Converts a Win32 status code into a result.
fn check(code: u32) -> std::io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(code as i32))
    }
}

/// Null-terminated UTF-16.
fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain([0]).collect()
}
