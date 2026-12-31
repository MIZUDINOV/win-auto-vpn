//! The few Windows calls the interface needs.

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, GetLastError, HANDLE, HWND, LPARAM, RECT,
    WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, INFINITE, SetEvent, WaitForSingleObject,
};
use windows::Win32::UI::HiDpi::GetDpiForSystem;
use windows::Win32::UI::Shell::{
    QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN, SEE_MASK_NOASYNC,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHQueryUserNotificationState, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    ASFW_ANY, AllowSetForegroundWindow, EnumWindows, GWL_EXSTYLE, GetWindowLongPtrW,
    GetWindowThreadProcessId, IsWindowVisible, PostMessageW, SPI_GETWORKAREA, SW_HIDE,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SetWindowLongPtrW, SystemParametersInfoW, WM_CLOSE,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
};
use windows::core::{BOOL, HSTRING, PCWSTR, w};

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

/// Both copies of the program open the same event by this name.
fn second_start_event() -> windows::core::Result<HANDLE> {
    // SAFETY: the name is a valid constant string and no attributes are passed.
    unsafe { CreateEventW(None, false, false, w!("Local\\VpnUiSecondStart")) }
}

/// Calls `act`, on a thread of its own, whenever the program is started again.
pub fn on_second_start(act: impl Fn() + Send + 'static) -> std::io::Result<()> {
    let event = second_start_event()?.0 as usize;
    std::thread::Builder::new()
        .name("second start".into())
        .spawn(move || {
            // SAFETY: the handle is never closed, so it stays valid.
            while unsafe { WaitForSingleObject(HANDLE(event as _), INFINITE) } == WAIT_OBJECT_0 {
                act();
            }
        })?;
    Ok(())
}

/// Asks the copy that already runs to show its window.
pub fn show_first_instance() {
    if let Ok(event) = second_start_event() {
        // SAFETY: the handle was opened just now and is closed once.
        unsafe {
            // Only a program the user has just started may pass this right on.
            let _ = AllowSetForegroundWindow(ASFW_ANY);
            let _ = SetEvent(event);
            let _ = CloseHandle(event);
        }
    }
}

/// Shows a folder in Explorer.
pub fn open_dir(dir: &std::path::Path) -> std::io::Result<()> {
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let explorer = std::path::Path::new(&windows).join("explorer.exe");
    std::process::Command::new(explorer).arg(dir).spawn()?;
    Ok(())
}

const SERVICE_EXE: &str = "vpn-service.exe";
/// How long a started service may take to answer.
const START_LIMIT_MS: u32 = 15_000;

/// Starts the service that lies next to this program, with administrator
/// rights and without a window. Returns `Ok` when it is still running after
/// `START_LIMIT_MS`; blocks until then, so it needs a thread of its own.
pub fn start_service() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Не удалось найти папку программы: {e}"))?
        .with_file_name(SERVICE_EXE);
    if !exe.is_file() {
        return Err(format!("Рядом с программой нет файла {SERVICE_EXE}"));
    }
    let file = HSTRING::from(exe.as_path());
    let dir = HSTRING::from(exe.parent().unwrap_or(&exe));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: w!("--allow-network-changes --background"),
        lpDirectory: PCWSTR(dir.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: all strings outlive the call, and COM is released on the same
    // thread only if it was initialised here.
    let started = unsafe {
        let com = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        let started = ShellExecuteExW(&mut info);
        if com.is_ok() {
            CoUninitialize();
        }
        started
    };
    if let Err(e) = started {
        return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
            "Без разрешения администратора служба не запустится".into()
        } else {
            format!("Не удалось запустить службу: {}", e.message())
        });
    }
    // SAFETY: SEE_MASK_NOCLOSEPROCESS makes the handle ours. It may be null,
    // in which case the wait fails at once and there is nothing to close.
    let ended = unsafe {
        let ended = WaitForSingleObject(info.hProcess, START_LIMIT_MS) == WAIT_OBJECT_0;
        if !info.hProcess.is_invalid() {
            let _ = CloseHandle(info.hProcess);
        }
        ended
    };
    if ended {
        return Err(
            "Служба сразу остановилась. Подробности в папке logs рядом с программой".into(),
        );
    }
    Ok(())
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
