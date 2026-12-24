//! Facts about running processes, read with the least possible access.

use std::io;
use std::mem::size_of;

use vpn_core::process::{ProcessKey, ProcessStart};
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, STILL_ACTIVE};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_BASIC_INFORMATION,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR, w};

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle is open and owned by this value.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// The only access right ever requested on another process.
fn open(pid: u32) -> io::Result<Owned> {
    // SAFETY: takes plain values.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }?;
    Ok(Owned(h))
}

/// Fails for a process that has already ended. Such a process can stay
/// visible for as long as another program holds a handle to it.
fn creation_time(h: &Owned) -> io::Result<u64> {
    let mut code = 0;
    // SAFETY: valid handle and output pointer.
    unsafe { GetExitCodeProcess(h.0, &mut code) }?;
    if code != STILL_ACTIVE.0 as u32 {
        return Err(io::ErrorKind::NotFound.into());
    }
    let [mut created, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: valid handle and output pointers.
    unsafe { GetProcessTimes(h.0, &mut created, &mut exit, &mut kernel, &mut user) }?;
    Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

fn image_path(h: &Owned) -> Option<String> {
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    // SAFETY: `len` holds the buffer size in characters.
    unsafe {
        QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
    }
    .ok()?;
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

fn parent_pid(h: &Owned) -> u32 {
    let mut info = PROCESS_BASIC_INFORMATION::default();
    // SAFETY: the buffer has the exact size this information class expects.
    let status = unsafe {
        NtQueryInformationProcess(
            h.0,
            ProcessBasicInformation,
            (&raw mut info).cast(),
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status.is_ok() {
        info.InheritedFromUniqueProcessId as u32
    } else {
        0
    }
}

/// Identity of a running process, cheap enough for every new connection.
pub fn key(pid: u32) -> io::Result<ProcessKey> {
    Ok(ProcessKey {
        pid,
        created: creation_time(&open(pid)?)?,
    })
}

pub fn query(pid: u32) -> io::Result<ProcessStart> {
    let h = open(pid)?;
    Ok(ProcessStart {
        key: ProcessKey {
            pid,
            created: creation_time(&h)?,
        },
        parent_pid: parent_pid(&h),
        path: image_path(&h),
    })
}

/// All processes that can be opened, parents before children.
pub fn snapshot() -> io::Result<Vec<ProcessStart>> {
    // SAFETY: takes plain values; the handle is closed by `Owned`.
    let snap = Owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut all = Vec::new();
    // SAFETY: `dwSize` is set as the API requires.
    let mut more = unsafe { Process32FirstW(snap.0, &mut entry) }.is_ok();
    while more {
        if let Ok(p) = query(entry.th32ProcessID) {
            all.push(p);
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snap.0, &mut entry) }.is_ok();
    }
    all.sort_by_key(|p| p.key.created);
    Ok(all)
}

/// Company name from the version resource. Anyone can put any text there, so
/// it is only good for suggestions that the user confirms.
pub fn company_name(path: &str) -> Option<String> {
    // Opening a network path would send the computer's credentials there.
    if !vpn_core::paths::is_local_absolute(path) {
        return None;
    }
    let file = crate::wide(path);
    let file = PCWSTR(file.as_ptr());
    // SAFETY: `file` is null-terminated and outlives the calls. Pointers from
    // VerQueryValueW point into `data` and are read before it is dropped.
    unsafe {
        let size = GetFileVersionInfoSizeW(file, None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(file, None, size, data.as_mut_ptr().cast()).ok()?;

        let mut ptr = std::ptr::null_mut();
        let mut len = 0u32;
        let found = VerQueryValueW(
            data.as_ptr().cast(),
            w!("\\VarFileInfo\\Translation"),
            &mut ptr,
            &mut len,
        );
        if !found.as_bool() || len < 4 {
            return None;
        }
        let lang = ptr.cast::<u16>().read_unaligned();
        let page = ptr.cast::<u16>().add(1).read_unaligned();
        let name = crate::wide(format!(
            "\\StringFileInfo\\{lang:04x}{page:04x}\\CompanyName"
        ));
        let found = VerQueryValueW(
            data.as_ptr().cast(),
            PCWSTR(name.as_ptr()),
            &mut ptr,
            &mut len,
        );
        if !found.as_bool() || len == 0 {
            return None;
        }
        let text = std::slice::from_raw_parts(ptr.cast::<u16>(), len as usize);
        let text = String::from_utf16_lossy(text);
        let text = text.trim_end_matches('\0').trim();
        (!text.is_empty()).then(|| text.to_owned())
    }
}
