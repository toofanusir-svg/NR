//! Windows Service Control Manager (SCM) integration & portable self-install helpers.
//!
//! Pure Rust (zero external crates). Lets both `nr-service.exe` and standalone portable
//! `nr-client.exe` register, start, stop, query, uninstall, and run natively as the
//! `NRRemoteService` Windows service without SCM Error 1053.

pub const SERVICE_NAME: &str = "NRRemoteService";
pub const SERVICE_DISPLAY_NAME: &str = "NR Remote Desktop Service";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceInfo {
    pub installed: bool,
    pub running: bool,
    pub state: String, // "running" | "stopped" | "paused" | "not_installed" | "unknown"
    pub bin_path: String,
}

#[cfg(windows)]
fn apply_no_window(cmd: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x0800_0000);
}

#[cfg(not(windows))]
fn apply_no_window(_cmd: &mut std::process::Command) {}

/// Query current status of `NRRemoteService`.
pub fn query_service() -> ServiceInfo {
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("sc.exe");
        apply_no_window(&mut cmd);
        let Ok(out) = cmd.args(["query", SERVICE_NAME]).output() else {
            return ServiceInfo {
                installed: false,
                running: false,
                state: "unknown".to_owned(),
                bin_path: String::new(),
            };
        };
        if !out.status.success() {
            return ServiceInfo {
                installed: false,
                running: false,
                state: "not_installed".to_owned(),
                bin_path: String::new(),
            };
        }
        let text = String::from_utf8_lossy(&out.stdout).to_ascii_uppercase();
        let (running, state) = if text.contains("RUNNING") {
            (true, "running")
        } else if text.contains("STOPPED") {
            (false, "stopped")
        } else if text.contains("PAUSED") {
            (false, "paused")
        } else {
            (false, "unknown")
        };

        let mut cfg_cmd = std::process::Command::new("sc.exe");
        apply_no_window(&mut cfg_cmd);
        let bin_path = cfg_cmd
            .args(["qc", SERVICE_NAME])
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .find(|l| l.contains("BINARY_PATH_NAME"))
                    .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_owned()))
                    .unwrap_or_default()
            })
            .unwrap_or_default();

        ServiceInfo {
            installed: true,
            running,
            state: state.to_owned(),
            bin_path,
        }
    }
    #[cfg(not(windows))]
    {
        ServiceInfo {
            installed: false,
            running: false,
            state: "not_installed".to_owned(),
            bin_path: String::new(),
        }
    }
}

/// Register and start `NRRemoteService` pointing at `bin_path_with_args`.
/// Must be called from an elevated (Administrator) process on Windows.
pub fn register_and_start_service(bin_path: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut stop = std::process::Command::new("sc.exe");
        apply_no_window(&mut stop);
        let _ = stop.args(["stop", SERVICE_NAME]).output();
        std::thread::sleep(std::time::Duration::from_millis(400));

        let mut del = std::process::Command::new("sc.exe");
        apply_no_window(&mut del);
        let _ = del.args(["delete", SERVICE_NAME]).output();
        std::thread::sleep(std::time::Duration::from_millis(400));

        let bin_arg = format!("binPath= {bin_path}");
        let disp_arg = format!("DisplayName= {SERVICE_DISPLAY_NAME}");
        let mut create = std::process::Command::new("sc.exe");
        apply_no_window(&mut create);
        let out = create
            .args(["create", SERVICE_NAME, &bin_arg, "start=", "auto", &disp_arg])
            .output()
            .map_err(|e| format!("sc create failed: {e}"))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            return Err(format!("ثبت سرویس ناموفق بود (نیاز به دسترسی Administrator): {msg} {err}"));
        }

        let mut desc = std::process::Command::new("sc.exe");
        apply_no_window(&mut desc);
        let _ = desc
            .args([
                "description",
                SERVICE_NAME,
                "NR Remote Desktop background service for unattended access and UAC support.",
            ])
            .output();

        // Configure automatic restart on failure
        let mut fail = std::process::Command::new("sc.exe");
        apply_no_window(&mut fail);
        let _ = fail
            .args(["failure", SERVICE_NAME, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/30000"])
            .output();

        control_service("start")
    }
    #[cfg(not(windows))]
    {
        let _ = bin_path;
        Err("Windows Service installation is only supported on Windows.".to_owned())
    }
}

/// Start, stop, or restart `NRRemoteService`.
pub fn control_service(action: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        match action {
            "start" => {
                let mut c = std::process::Command::new("sc.exe");
                apply_no_window(&mut c);
                let out = c.args(["start", SERVICE_NAME]).output().map_err(|e| e.to_string())?;
                if !out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout);
                    if !s.contains("1056") {
                        return Err(format!("شروع سرویس ناموفق بود: {}", s.trim()));
                    }
                }
                Ok(())
            }
            "stop" => {
                let mut c = std::process::Command::new("sc.exe");
                apply_no_window(&mut c);
                let _ = c.args(["stop", SERVICE_NAME]).output();
                Ok(())
            }
            "restart" => {
                let _ = control_service("stop");
                std::thread::sleep(std::time::Duration::from_millis(800));
                control_service("start")
            }
            _ => Err("عملیات نامعتبر است.".to_owned()),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = action;
        Err("Windows-only".to_owned())
    }
}

/// Stop and remove `NRRemoteService`.
pub fn remove_service() -> Result<(), String> {
    #[cfg(windows)]
    {
        let _ = control_service("stop");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut c = std::process::Command::new("sc.exe");
        apply_no_window(&mut c);
        let out = c.args(["delete", SERVICE_NAME]).output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !s.contains("1060") {
                return Err(format!("حذف سرویس ناموفق بود: {s}"));
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err("Windows-only".to_owned())
    }
}

/// Launch `exe_path` with `args_str` elevated via Windows UAC (`RunAs`).
pub fn run_elevated_and_wait(exe_path: &str, args_str: &str) -> Result<bool, String> {
    #[cfg(windows)]
    {
        let esc_exe = exe_path.replace('\'', "''");
        let esc_args = args_str.replace('\'', "''");
        let script = if esc_args.is_empty() {
            format!(
                "$p = Start-Process -FilePath '{esc_exe}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
            )
        } else {
            format!(
                "$p = Start-Process -FilePath '{esc_exe}' -ArgumentList '{esc_args}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
            )
        };
        let mut cmd = std::process::Command::new("powershell.exe");
        apply_no_window(&mut cmd);
        let status = cmd
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .status()
            .map_err(|e| format!("اجرای درخواست دسترسی Administrator ناموفق بود: {e}"))?;
        Ok(status.success())
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_path, args_str);
        Err("Windows-only".to_owned())
    }
}

/// Runs inside the Windows Service Control Manager (SCM) process cleanly, reporting
/// `SERVICE_RUNNING` / `SERVICE_STOPPED` and executing `worker` until stop is signaled.
#[cfg(windows)]
pub fn run_as_windows_service(worker: fn(&std::sync::atomic::AtomicBool)) -> Result<(), String> {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_START_PENDING: u32 = 0x0000_0002;
    const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[repr(C)]
    struct ServiceTableEntryW {
        lp_service_name: *const u16,
        lp_service_proc: Option<extern "system" fn(u32, *mut *mut u16)>,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerW(
            lp_service_name: *const u16,
            lp_handler_proc: extern "system" fn(u32),
        ) -> *mut c_void;
        fn SetServiceStatus(h_service_status: *mut c_void, lp_service_status: *const ServiceStatus) -> i32;
    }

    static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static STOP_FLAG: AtomicBool = AtomicBool::new(false);
    static WORKER_FN: AtomicUsize = AtomicUsize::new(0);

    unsafe fn set_state(state: u32, accepted: u32, wait_hint: u32) {
        let h = STATUS_HANDLE.load(Ordering::SeqCst) as *mut c_void;
        if h.is_null() {
            return;
        }
        let ss = ServiceStatus {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: state,
            dw_controls_accepted: accepted,
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: wait_hint,
        };
        SetServiceStatus(h, &ss);
    }

    extern "system" fn ctrl_handler(ctrl: u32) {
        if ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN {
            STOP_FLAG.store(true, Ordering::SeqCst);
            unsafe { set_state(SERVICE_STOP_PENDING, 0, 5000) };
        }
    }

    extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name: Vec<u16> = SERVICE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
        let h = unsafe { RegisterServiceCtrlHandlerW(name.as_ptr(), ctrl_handler) };
        STATUS_HANDLE.store(h as usize, Ordering::SeqCst);
        unsafe { set_state(SERVICE_START_PENDING, 0, 5000) };
        unsafe { set_state(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0) };

        let fp = WORKER_FN.load(Ordering::SeqCst);
        if fp != 0 {
            let f: fn(&AtomicBool) = unsafe { std::mem::transmute(fp) };
            f(&STOP_FLAG);
        }

        unsafe { set_state(SERVICE_STOPPED, 0, 0) };
    }

    STOP_FLAG.store(false, Ordering::SeqCst);
    WORKER_FN.store(worker as usize, Ordering::SeqCst);
    let name: Vec<u16> = SERVICE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    let table = [
        ServiceTableEntryW {
            lp_service_name: name.as_ptr(),
            lp_service_proc: Some(service_main),
        },
        ServiceTableEntryW {
            lp_service_name: std::ptr::null(),
            lp_service_proc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err("StartServiceCtrlDispatcherW failed (must be launched by Windows SCM)".to_owned());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn run_as_windows_service(_worker: fn(&std::sync::atomic::AtomicBool)) -> Result<(), String> {
    Err("Windows SCM is only available on Windows.".to_owned())
}
