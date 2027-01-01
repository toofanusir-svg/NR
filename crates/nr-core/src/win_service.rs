//! Windows Service Control Manager (SCM) integration & portable self-install helpers.
//!
//! Pure Rust (zero external crates). Uses native Win32 Unicode `advapi32.dll` APIs
//! (`OpenSCManagerW`, `CreateServiceW`, `StartServiceW`, `ControlService`, `DeleteService`)
//! so paths with spaces like `C:\Program Files\NR\nr-client.exe` never break due to
//! `sc.exe` command-line quoting, and returns clear Win32 error details.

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
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn apply_no_window(cmd: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x0800_0000);
}

#[cfg(windows)]
mod win_scm {
    use std::ffi::c_void;

    pub const SC_MANAGER_ALL_ACCESS: u32 = 0x000F_003F;
    pub const SC_MANAGER_CONNECT: u32 = 0x0001;
    pub const SERVICE_ALL_ACCESS: u32 = 0x000F_01FF;
    pub const SERVICE_QUERY_STATUS: u32 = 0x0004;
    pub const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    pub const SERVICE_START: u32 = 0x0010;
    pub const SERVICE_STOP: u32 = 0x0020;
    pub const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    pub const SERVICE_AUTO_START: u32 = 0x0000_0002;
    pub const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;
    pub const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;

    pub const SERVICE_STOPPED: u32 = 1;
    pub const SERVICE_START_PENDING: u32 = 2;
    pub const SERVICE_STOP_PENDING: u32 = 3;
    pub const SERVICE_RUNNING: u32 = 4;
    pub const SERVICE_PAUSED: u32 = 7;

    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
    pub const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
    pub const ERROR_SERVICE_EXISTS: u32 = 1073;

    #[repr(C)]
    pub struct ServiceStatus {
        pub dw_service_type: u32,
        pub dw_current_state: u32,
        pub dw_controls_accepted: u32,
        pub dw_win32_exit_code: u32,
        pub dw_service_specific_exit_code: u32,
        pub dw_check_point: u32,
        pub dw_wait_hint: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        pub fn OpenSCManagerW(
            lp_machine_name: *const u16,
            lp_database_name: *const u16,
            dw_desired_access: u32,
        ) -> *mut c_void;
        pub fn OpenServiceW(
            h_sc_manager: *mut c_void,
            lp_service_name: *const u16,
            dw_desired_access: u32,
        ) -> *mut c_void;
        pub fn CreateServiceW(
            h_sc_manager: *mut c_void,
            lp_service_name: *const u16,
            lp_display_name: *const u16,
            dw_desired_access: u32,
            dw_service_type: u32,
            dw_start_type: u32,
            dw_error_control: u32,
            lp_binary_path_name: *const u16,
            lp_load_order_group: *const u16,
            lpdw_tag_id: *mut u32,
            lp_dependencies: *const u16,
            lp_service_start_name: *const u16,
            lp_password: *const u16,
        ) -> *mut c_void;
        pub fn ChangeServiceConfigW(
            h_service: *mut c_void,
            dw_service_type: u32,
            dw_start_type: u32,
            dw_error_control: u32,
            lp_binary_path_name: *const u16,
            lp_load_order_group: *const u16,
            lpdw_tag_id: *mut u32,
            lp_dependencies: *const u16,
            lp_service_start_name: *const u16,
            lp_password: *const u16,
            lp_display_name: *const u16,
        ) -> i32;
        pub fn StartServiceW(
            h_service: *mut c_void,
            dw_num_service_args: u32,
            lp_service_arg_vectors: *const *const u16,
        ) -> i32;
        pub fn ControlService(
            h_service: *mut c_void,
            dw_control: u32,
            lp_service_status: *mut ServiceStatus,
        ) -> i32;
        pub fn QueryServiceStatus(
            h_service: *mut c_void,
            lp_service_status: *mut ServiceStatus,
        ) -> i32;
        pub fn DeleteService(h_service: *mut c_void) -> i32;
        pub fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
    }
}

/// Query current status of `NRRemoteService`.
pub fn query_service() -> ServiceInfo {
    #[cfg(windows)]
    unsafe {
        let scm = win_scm::OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            win_scm::SC_MANAGER_CONNECT,
        );
        if scm.is_null() {
            return ServiceInfo {
                installed: false,
                running: false,
                state: "unknown".to_owned(),
                bin_path: String::new(),
            };
        }
        let name = to_wide(SERVICE_NAME);
        let svc = win_scm::OpenServiceW(
            scm,
            name.as_ptr(),
            win_scm::SERVICE_QUERY_STATUS | win_scm::SERVICE_QUERY_CONFIG,
        );
        if svc.is_null() {
            let err = win_scm::GetLastError();
            win_scm::CloseServiceHandle(scm);
            return ServiceInfo {
                installed: err != win_scm::ERROR_SERVICE_DOES_NOT_EXIST && err != 0,
                running: false,
                state: if err == win_scm::ERROR_SERVICE_DOES_NOT_EXIST {
                    "not_installed"
                } else {
                    "unknown"
                }
                .to_owned(),
                bin_path: String::new(),
            };
        }

        let mut st = win_scm::ServiceStatus {
            dw_service_type: 0,
            dw_current_state: 0,
            dw_controls_accepted: 0,
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: 0,
        };
        let (running, state) = if win_scm::QueryServiceStatus(svc, &mut st) != 0 {
            match st.dw_current_state {
                win_scm::SERVICE_RUNNING => (true, "running"),
                win_scm::SERVICE_START_PENDING => (false, "starting"),
                win_scm::SERVICE_STOP_PENDING => (false, "stopping"),
                win_scm::SERVICE_STOPPED => (false, "stopped"),
                win_scm::SERVICE_PAUSED => (false, "paused"),
                _ => (false, "unknown"),
            }
        } else {
            (false, "unknown")
        };
        win_scm::CloseServiceHandle(svc);
        win_scm::CloseServiceHandle(scm);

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

/// Register (or update) and start `NRRemoteService` using native `CreateServiceW`.
/// Must be called from an elevated (Administrator) process on Windows.
pub fn register_and_start_service(bin_path: &str) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        let scm = win_scm::OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            win_scm::SC_MANAGER_ALL_ACCESS,
        );
        if scm.is_null() {
            let err = win_scm::GetLastError();
            return Err(format!("OpenSCManagerW failed (error {err}). نیاز به دسترسی Administrator است."));
        }

        let name = to_wide(SERVICE_NAME);
        let disp = to_wide(SERVICE_DISPLAY_NAME);
        let bin = to_wide(bin_path);

        // Stop if currently running so binary update/re-register succeeds cleanly
        let existing = win_scm::OpenServiceW(scm, name.as_ptr(), win_scm::SERVICE_ALL_ACCESS);
        let svc = if !existing.is_null() {
            let mut st = win_scm::ServiceStatus {
                dw_service_type: 0,
                dw_current_state: 0,
                dw_controls_accepted: 0,
                dw_win32_exit_code: 0,
                dw_service_specific_exit_code: 0,
                dw_check_point: 0,
                dw_wait_hint: 0,
            };
            let _ = win_scm::ControlService(existing, win_scm::SERVICE_CONTROL_STOP, &mut st);
            for _ in 0..10 {
                if win_scm::QueryServiceStatus(existing, &mut st) != 0
                    && st.dw_current_state == win_scm::SERVICE_STOPPED
                {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            if win_scm::ChangeServiceConfigW(
                existing,
                win_scm::SERVICE_WIN32_OWN_PROCESS,
                win_scm::SERVICE_AUTO_START,
                win_scm::SERVICE_ERROR_NORMAL,
                bin.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                disp.as_ptr(),
            ) == 0
            {
                let err = win_scm::GetLastError();
                win_scm::CloseServiceHandle(existing);
                win_scm::CloseServiceHandle(scm);
                return Err(format!("ChangeServiceConfigW failed (error {err})"));
            }
            existing
        } else {
            let created = win_scm::CreateServiceW(
                scm,
                name.as_ptr(),
                disp.as_ptr(),
                win_scm::SERVICE_ALL_ACCESS,
                win_scm::SERVICE_WIN32_OWN_PROCESS,
                win_scm::SERVICE_AUTO_START,
                win_scm::SERVICE_ERROR_NORMAL,
                bin.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            if created.is_null() {
                let err = win_scm::GetLastError();
                win_scm::CloseServiceHandle(scm);
                if err == win_scm::ERROR_SERVICE_EXISTS {
                    return control_service("start");
                }
                return Err(format!("CreateServiceW failed (error {err})"));
            }
            created
        };

        let start_ok = win_scm::StartServiceW(svc, 0, std::ptr::null());
        let start_err = if start_ok == 0 { win_scm::GetLastError() } else { 0 };

        // Wait up to 4 seconds for SERVICE_RUNNING
        let mut running = false;
        let mut last_state = 0u32;
        if start_ok != 0 || start_err == win_scm::ERROR_SERVICE_ALREADY_RUNNING {
            for _ in 0..20 {
                let mut st = win_scm::ServiceStatus {
                    dw_service_type: 0,
                    dw_current_state: 0,
                    dw_controls_accepted: 0,
                    dw_win32_exit_code: 0,
                    dw_service_specific_exit_code: 0,
                    dw_check_point: 0,
                    dw_wait_hint: 0,
                };
                if win_scm::QueryServiceStatus(svc, &mut st) != 0 {
                    last_state = st.dw_current_state;
                    if st.dw_current_state == win_scm::SERVICE_RUNNING {
                        running = true;
                        break;
                    }
                    if st.dw_current_state == win_scm::SERVICE_STOPPED && st.dw_win32_exit_code != 0 {
                        break;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }

        win_scm::CloseServiceHandle(svc);
        win_scm::CloseServiceHandle(scm);

        // Configure auto-restart on failure (best effort)
        let mut fail = std::process::Command::new("sc.exe");
        apply_no_window(&mut fail);
        let _ = fail
            .args([
                "failure",
                SERVICE_NAME,
                "reset=",
                "86400",
                "actions=",
                "restart/5000/restart/10000/restart/30000",
            ])
            .output();

        if running {
            Ok(())
        } else if start_err != 0 && start_err != win_scm::ERROR_SERVICE_ALREADY_RUNNING {
            Err(format!("StartServiceW failed (error {start_err}). مسیر: {bin_path}"))
        } else {
            Err(format!("سرویس ثبت شد ولی فعال نشد (state={last_state}). مسیر: {bin_path}"))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = bin_path;
        Err("Windows Service installation is only supported on Windows.".to_owned())
    }
}

/// Start, stop, or restart `NRRemoteService`.
/// Returns `Err("ACCESS_DENIED: ...")` when caller lacks Administrator privileges.
pub fn control_service(action: &str) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        let scm = win_scm::OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            win_scm::SC_MANAGER_CONNECT,
        );
        if scm.is_null() {
            let err = win_scm::GetLastError();
            return Err(format!("ACCESS_DENIED: OpenSCManagerW ({err})"));
        }
        let name = to_wide(SERVICE_NAME);
        let access = match action {
            "start" => win_scm::SERVICE_START | win_scm::SERVICE_QUERY_STATUS,
            "stop" => win_scm::SERVICE_STOP | win_scm::SERVICE_QUERY_STATUS,
            "restart" => win_scm::SERVICE_START | win_scm::SERVICE_STOP | win_scm::SERVICE_QUERY_STATUS,
            _ => {
                win_scm::CloseServiceHandle(scm);
                return Err("عملیات نامعتبر است.".to_owned());
            }
        };
        let svc = win_scm::OpenServiceW(scm, name.as_ptr(), access);
        if svc.is_null() {
            let err = win_scm::GetLastError();
            win_scm::CloseServiceHandle(scm);
            if err == win_scm::ERROR_ACCESS_DENIED {
                return Err("ACCESS_DENIED: نیاز به تأیید دسترسی Administrator (UAC)".to_owned());
            }
            if err == win_scm::ERROR_SERVICE_DOES_NOT_EXIST {
                return Err("سرویس NRRemoteService نصب نیست.".to_owned());
            }
            return Err(format!("OpenServiceW failed (error {err})"));
        }

        let mut st = win_scm::ServiceStatus {
            dw_service_type: 0,
            dw_current_state: 0,
            dw_controls_accepted: 0,
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: 0,
        };

        let result = match action {
            "stop" => {
                let _ = win_scm::ControlService(svc, win_scm::SERVICE_CONTROL_STOP, &mut st);
                Ok(())
            }
            "restart" => {
                let _ = win_scm::ControlService(svc, win_scm::SERVICE_CONTROL_STOP, &mut st);
                for _ in 0..10 {
                    if win_scm::QueryServiceStatus(svc, &mut st) != 0
                        && st.dw_current_state == win_scm::SERVICE_STOPPED
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                let ok = win_scm::StartServiceW(svc, 0, std::ptr::null());
                let err = if ok == 0 { win_scm::GetLastError() } else { 0 };
                if ok != 0 || err == win_scm::ERROR_SERVICE_ALREADY_RUNNING {
                    Ok(())
                } else {
                    Err(format!("StartServiceW failed (error {err})"))
                }
            }
            "start" => {
                let ok = win_scm::StartServiceW(svc, 0, std::ptr::null());
                let err = if ok == 0 { win_scm::GetLastError() } else { 0 };
                if ok != 0 || err == win_scm::ERROR_SERVICE_ALREADY_RUNNING {
                    Ok(())
                } else {
                    Err(format!("StartServiceW failed (error {err})"))
                }
            }
            _ => Err("عملیات نامعتبر است.".to_owned()),
        };

        win_scm::CloseServiceHandle(svc);
        win_scm::CloseServiceHandle(scm);
        result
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
    unsafe {
        let scm = win_scm::OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            win_scm::SC_MANAGER_ALL_ACCESS,
        );
        if scm.is_null() {
            let err = win_scm::GetLastError();
            return Err(format!("ACCESS_DENIED: OpenSCManagerW ({err})"));
        }
        let name = to_wide(SERVICE_NAME);
        let svc = win_scm::OpenServiceW(scm, name.as_ptr(), win_scm::SERVICE_ALL_ACCESS);
        if svc.is_null() {
            let err = win_scm::GetLastError();
            win_scm::CloseServiceHandle(scm);
            if err == win_scm::ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(());
            }
            return Err(format!("OpenServiceW failed (error {err})"));
        }
        let mut st = win_scm::ServiceStatus {
            dw_service_type: 0,
            dw_current_state: 0,
            dw_controls_accepted: 0,
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: 0,
        };
        let _ = win_scm::ControlService(svc, win_scm::SERVICE_CONTROL_STOP, &mut st);
        std::thread::sleep(std::time::Duration::from_millis(400));
        let ok = win_scm::DeleteService(svc);
        let err = if ok == 0 { win_scm::GetLastError() } else { 0 };
        win_scm::CloseServiceHandle(svc);
        win_scm::CloseServiceHandle(scm);
        if ok != 0 || err == win_scm::ERROR_SERVICE_DOES_NOT_EXIST {
            Ok(())
        } else {
            Err(format!("DeleteService failed (error {err})"))
        }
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
        fn SetServiceStatus(
            h_service_status: *mut c_void,
            lp_service_status: *const win_scm::ServiceStatus,
        ) -> i32;
    }

    static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static STOP_FLAG: AtomicBool = AtomicBool::new(false);
    static WORKER_FN: AtomicUsize = AtomicUsize::new(0);

    unsafe fn set_state(state: u32, accepted: u32, wait_hint: u32) {
        let h = STATUS_HANDLE.load(Ordering::SeqCst) as *mut c_void;
        if h.is_null() {
            return;
        }
        let ss = win_scm::ServiceStatus {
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
        let name = to_wide(SERVICE_NAME);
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
    let name = to_wide(SERVICE_NAME);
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

/// Spawn `exe_path` with `args_str` inside the active Windows console session
/// (works even on the Windows lock/login screen before any user signs in!).
/// Must be called from a `LocalSystem` Windows Service process.
pub fn spawn_in_active_console_session(exe_path: &str, args_str: &str) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        use std::ffi::c_void;

        const TOKEN_DUPLICATE: u32 = 0x0002;
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
        const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;
        const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
        const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
        const SECURITY_IDENTIFICATION: i32 = 1;
        const TOKEN_PRIMARY: i32 = 1;
        const TOKEN_SESSION_ID_CLASS: i32 = 12;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;

        #[repr(C)]
        struct StartupInfoW {
            cb: u32,
            lp_reserved: *mut u16,
            lp_desktop: *mut u16,
            lp_title: *mut u16,
            dw_x: u32,
            dw_y: u32,
            dw_x_size: u32,
            dw_y_size: u32,
            dw_x_count_chars: u32,
            dw_y_count_chars: u32,
            dw_fill_attribute: u32,
            dw_flags: u32,
            w_show_window: u16,
            cb_reserved2: u16,
            lp_reserved2: *mut u8,
            h_std_input: *mut c_void,
            h_std_output: *mut c_void,
            h_std_error: *mut c_void,
        }

        #[repr(C)]
        struct ProcessInformation {
            h_process: *mut c_void,
            h_thread: *mut c_void,
            dw_process_id: u32,
            dw_thread_id: u32,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn WTSGetActiveConsoleSessionId() -> u32;
            fn GetCurrentProcess() -> *mut c_void;
            fn CloseHandle(h: *mut c_void) -> i32;
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn OpenProcessToken(
                process_handle: *mut c_void,
                desired_access: u32,
                token_handle: *mut *mut c_void,
            ) -> i32;
            fn DuplicateTokenEx(
                h_existing_token: *mut c_void,
                dw_desired_access: u32,
                lp_token_attributes: *const c_void,
                impersonation_level: i32,
                token_type: i32,
                ph_new_token: *mut *mut c_void,
            ) -> i32;
            fn SetTokenInformation(
                token_handle: *mut c_void,
                token_information_class: i32,
                token_information: *const c_void,
                token_information_length: u32,
            ) -> i32;
            fn CreateProcessAsUserW(
                h_token: *mut c_void,
                lp_application_name: *const u16,
                lp_command_line: *mut u16,
                lp_process_attributes: *const c_void,
                lp_thread_attributes: *const c_void,
                b_inherit_handles: i32,
                dw_creation_flags: u32,
                lp_environment: *const c_void,
                lp_current_directory: *const u16,
                lp_startup_info: *const StartupInfoW,
                lp_process_information: *mut ProcessInformation,
            ) -> i32;
        }

        let session_id = WTSGetActiveConsoleSessionId();
        if session_id == 0xFFFF_FFFF {
            return Err("No active console session".to_owned());
        }

        let mut h_tok: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ASSIGN_PRIMARY,
            &mut h_tok,
        ) == 0
        {
            return Err("OpenProcessToken failed".to_owned());
        }

        let mut h_dup: *mut c_void = std::ptr::null_mut();
        if DuplicateTokenEx(
            h_tok,
            MAXIMUM_ALLOWED,
            std::ptr::null(),
            SECURITY_IDENTIFICATION,
            TOKEN_PRIMARY,
            &mut h_dup,
        ) == 0
        {
            CloseHandle(h_tok);
            return Err("DuplicateTokenEx failed".to_owned());
        }
        CloseHandle(h_tok);

        if SetTokenInformation(
            h_dup,
            TOKEN_SESSION_ID_CLASS,
            (&session_id as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        ) == 0
        {
            CloseHandle(h_dup);
            return Err("SetTokenInformation(TokenSessionId) failed".to_owned());
        }

        let mut desktop = to_wide("winsta0\\default");
        let work_dir = std::path::Path::new(exe_path)
            .parent()
            .map(|p| to_wide(&p.display().to_string()));
        let mut cmd_line = to_wide(&format!("\"{exe_path}\" {args_str}"));

        let si = StartupInfoW {
            cb: std::mem::size_of::<StartupInfoW>() as u32,
            lp_reserved: std::ptr::null_mut(),
            lp_desktop: desktop.as_mut_ptr(),
            lp_title: std::ptr::null_mut(),
            dw_x: 0,
            dw_y: 0,
            dw_x_size: 0,
            dw_y_size: 0,
            dw_x_count_chars: 0,
            dw_y_count_chars: 0,
            dw_fill_attribute: 0,
            dw_flags: 0,
            w_show_window: 0,
            cb_reserved2: 0,
            lp_reserved2: std::ptr::null_mut(),
            h_std_input: std::ptr::null_mut(),
            h_std_output: std::ptr::null_mut(),
            h_std_error: std::ptr::null_mut(),
        };
        let mut pi = ProcessInformation {
            h_process: std::ptr::null_mut(),
            h_thread: std::ptr::null_mut(),
            dw_process_id: 0,
            dw_thread_id: 0,
        };

        let ok = CreateProcessAsUserW(
            h_dup,
            std::ptr::null(),
            cmd_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null(),
            work_dir.as_ref().map(|w| w.as_ptr()).unwrap_or(std::ptr::null()),
            &si,
            &mut pi,
        );
        CloseHandle(h_dup);
        if ok == 0 {
            return Err(format!("CreateProcessAsUserW failed (error {})", win_scm::GetLastError()));
        }
        CloseHandle(pi.h_thread);
        CloseHandle(pi.h_process);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_path, args_str);
        Err("Windows-only".to_owned())
    }
}
