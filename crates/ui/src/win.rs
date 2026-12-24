//! The few Windows calls the interface needs.

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, RECT, WPARAM,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::HiDpi::GetDpiForSystem;
use windows::Win32::UI::Shell::{
    QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN, SHQueryUserNotificationState,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GWL_EXSTYLE, GetWindowLongPtrW, GetWindowThreadProcessId, IsWindowVisible,
    PostMessageW, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SetWindowLongPtrW,
    SystemParametersInfoW, WM_CLOSE, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
};
use windows::core::{BOOL, w};

/// Held for the lifetime of the process; Windows releases it on exit.
pub struct SingleInstance(#[allow(dead_code)] HANDLE);

/// `None` when another copy already runs in this session.
pub fn single_instance() -> Option<SingleInstance> {
    // SAFETY: the name is a valid constant string and no attributes are passed.
    unsafe {
        let handle = CreateMutexW(None, false, w!("Local\\VpnUiSingleInstance")).ok()?;
        (GetLastError() != ERROR_ALREADY_EXISTS).then_some(SingleInstance(handle))
    }
}

/// Whether a popup would cover a full-screen game or a presentation.
pub fn is_full_screen() -> bool {
    // SAFETY: takes no input.
    let state = unsafe { SHQueryUserNotificationState() };
    state.is_ok_and(|s| {
        s == QUNS_BUSY || s == QUNS_RUNNING_D3D_FULL_SCREEN || s == QUNS_PRESENTATION_MODE
    })
}

/// Primary monitor without the taskbar: right and bottom edges in pixels.
pub fn work_area_corner() -> Option<(i32, i32)> {
    let mut r = RECT::default();
    // SAFETY: SPI_GETWORKAREA writes one RECT, which `r` provides.
    unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some((&raw mut r).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    }
    .ok()?;
    Some((r.right, r.bottom))
}

/// Scale factor of the primary monitor.
pub fn primary_scale() -> f32 {
    // SAFETY: takes no input.
    unsafe { GetDpiForSystem() as f32 / 96.0 }
}

/// Keeps the popup from taking the keyboard away from a game.
pub fn never_activate(window: &slint::Window) {
    let handle = window.window_handle();
    let Ok(handle) = handle.window_handle() else {
        return;
    };
    if let RawWindowHandle::Win32(h) = handle.as_raw() {
        let hwnd = HWND(h.hwnd.get() as *mut _);
        // SAFETY: the handle belongs to our live window on this thread.
        unsafe {
            let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let extra = (WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW).0 as isize;
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, style | extra);
        }
    }
}

/// Posts WM_CLOSE to visible windows of the given processes. The game decides
/// what to do with it; nothing is terminated by force.
pub fn close_windows(pids: &[u32]) {
    unsafe extern "system" fn visit(hwnd: HWND, param: LPARAM) -> BOOL {
        // SAFETY: `param` is the slice reference passed to EnumWindows below,
        // which returns before that reference goes out of scope.
        let pids = unsafe { *(param.0 as *const &[u32]) };
        let mut pid = 0;
        // SAFETY: `hwnd` comes from the enumeration; stale handles just fail.
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid != 0 && pids.contains(&pid) && IsWindowVisible(hwnd).as_bool() {
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
        true.into()
    }
    // SAFETY: `pids` outlives this synchronous call.
    unsafe {
        let _ = EnumWindows(Some(visit), LPARAM(&raw const pids as isize));
    }
}
