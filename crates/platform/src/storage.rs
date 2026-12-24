//! Protected storage in `%ProgramData%`.

use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows::core::{PCWSTR, w};
use zeroize::{Zeroize, Zeroizing};

struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: allocated by Windows with LocalAlloc.
        unsafe { LocalFree(Some(HLOCAL(self.0))) };
    }
}

/// Opens the data directory, creating it for SYSTEM and administrators only.
/// A directory that somebody else has prepared in advance is refused.
pub fn data_dir() -> io::Result<PathBuf> {
    let base = std::env::var_os("ProgramData")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "ProgramData is not set"))?;
    let dir = PathBuf::from(base).join("VpnService");
    let name = crate::wide(&dir);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: constant input and valid pointers; the descriptor is kept alive
    // by `_guard` until the directory has been created.
    let created = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
        let _guard = Local(sd.0);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&attributes))
    };
    match created {
        Ok(()) => Ok(dir),
        Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => {
            let real = std::fs::symlink_metadata(&dir)?.file_type().is_dir();
            if real && owned_by_system(&name)? {
                Ok(dir)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Папка данных службы создана посторонней программой",
                ))
            }
        }
        Err(e) => Err(e.into()),
    }
}

fn owned_by_system(name: &[u16]) -> io::Result<bool> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: null-terminated name; `owner` points into `sd`, which is freed
    // by the guard after the comparison.
    unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut sd,
        )
        .ok()?;
        let _guard = Local(sd.0);
        Ok(IsWellKnownSid(owner, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool())
    }
}

/// Replaces a file in one step, so a crash leaves the old or the new version.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let temp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&temp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    let (from, to) = (crate::wide(&temp), crate::wide(path));
    // SAFETY: both names are null-terminated and outlive the call.
    unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }?;
    Ok(())
}

/// Encrypts with DPAPI for the current account, which is SYSTEM.
pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
    let input = blob(data)?;
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` borrows `data`, which outlives the call.
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )?;
        Ok(take(out).to_vec())
    }
}

pub fn unprotect(data: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let input = blob(data)?;
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` borrows `data`, which outlives the call.
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )?;
        Ok(take(out))
    }
}

fn blob(data: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
    Ok(CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(io::Error::other)?,
        pbData: data.as_ptr().cast_mut(),
    })
}

/// Copies the output of a DPAPI call and wipes the original.
///
/// # Safety
/// `out` must have been filled by a successful DPAPI call.
unsafe fn take(out: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
    let _guard = Local(out.pbData.cast());
    if out.pbData.is_null() || out.cbData == 0 {
        return Zeroizing::default();
    }
    // SAFETY: Windows allocated `cbData` bytes at `pbData` for us.
    let bytes = unsafe { std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize) };
    let copy = Zeroizing::new(bytes.to_vec());
    bytes.zeroize();
    copy
}
