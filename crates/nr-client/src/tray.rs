//! Pure-Rust Win32 System Tray icon (`Shell_NotifyIconW`) with right-click popup menu.
//!
//! Displays NR's embedded icon next to the Windows clock whenever NR Client or
//! `NRRemoteService` is active, letting users open the UI, inspect/restart/stop the
//! service, or completely exit and kill the service & background workers.

#[cfg(windows)]
pub fn run_tray_loop() {
    use std::ffi::c_void;
    use std::process::Command;

    const WM_DESTROY: u32 = 0x0002;
    const WM_COMMAND: u32 = 0x0111;
    const WM_USER_TRAY: u32 = 0x0400 + 42;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_CONTEXTMENU: u32 = 0x007B;

    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_DELETE: u32 = 0x0000_0002;
    const NIF_MESSAGE: u32 = 0x0000_0001;
    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;

    const MF_STRING: u32 = 0x0000_0000;
    const MF_SEPARATOR: u32 = 0x0000_0800;
    const MF_GRAYED: u32 = 0x0000_0001;
    const TPM_BOTTOMALIGN: u32 = 0x0020;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_NONOTIFY: u32 = 0x0080;
    const TPM_RETURNCMD: u32 = 0x0100;

    const ID_OPEN: usize = 1001;
    const ID_STATUS: usize = 1002;
    const ID_RESTART_SVC: usize = 1003;
    const ID_STOP_SVC: usize = 1004;
    const ID_EXIT_KILL: usize = 1005;

    const ERROR_ALREADY_EXISTS: u32 = 183;

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: *mut c_void,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        h_wnd: *mut c_void,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: *mut c_void,
        sz_tip: [u16; 128],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
        fn CreateMutexW(attrs: *const c_void, initial_owner: i32, name: *const u16) -> *mut c_void;
        fn GetLastError() -> u32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(wc: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: *mut c_void,
            menu: *mut c_void,
            instance: *mut c_void,
            param: *mut c_void,
        ) -> *mut c_void;
        fn DefWindowProcW(hwnd: *mut c_void, msg: u32, w: usize, l: isize) -> isize;
        fn GetMessageW(msg: *mut Msg, hwnd: *mut c_void, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn PostQuitMessage(code: i32);
        fn DestroyWindow(hwnd: *mut c_void) -> i32;
        fn LoadIconW(instance: *mut c_void, name: *const u16) -> *mut c_void;
        fn CreatePopupMenu() -> *mut c_void;
        fn AppendMenuW(menu: *mut c_void, flags: u32, id: usize, text: *const u16) -> i32;
        fn TrackPopupMenu(
            menu: *mut c_void,
            flags: u32,
            x: i32,
            y: i32,
            reserved: i32,
            hwnd: *mut c_void,
            rect: *const c_void,
        ) -> i32;
        fn DestroyMenu(menu: *mut c_void) -> i32;
        fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
        fn GetCursorPos(pt: *mut Point) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_main_ui() {
        if let Ok(exe) = std::env::current_exe() {
            let mut cmd = Command::new(exe);
            crate::apply_no_window(&mut cmd);
            let _ = cmd.spawn();
        }
    }

    fn service_control_elevated(action: &str) {
        if nr_core::win_service::control_service(action).is_err() {
            if let Ok(exe) = std::env::current_exe() {
                let _ = nr_core::win_service::run_elevated_and_wait(
                    &exe.display().to_string(),
                    &format!("--control-service {action}"),
                );
            }
        }
    }

    fn full_exit_and_kill_service(hwnd: *mut c_void) {
        let svc = nr_core::win_service::query_service();
        if svc.installed && svc.running {
            service_control_elevated("stop");
        }
        // Kill any running headless/UI nr-client & nr-service workers (except ourselves, which exits right after)
        let my_pid = std::process::id();
        let ps = format!(
            "Get-Process nr-client,nr-service,NR-User-Portable*,NR-Admin-Portable* -ErrorAction SilentlyContinue | Where-Object {{ $_.Id -ne {my_pid} }} | Stop-Process -Force -ErrorAction SilentlyContinue"
        );
        let mut c = Command::new("powershell.exe");
        crate::apply_no_window(&mut c);
        let _ = c.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps]).status();

        unsafe {
            let nid = NotifyIconDataW {
                cb_size: std::mem::size_of::<NotifyIconDataW>() as u32,
                h_wnd: hwnd,
                u_id: 1,
                u_flags: 0,
                u_callback_message: 0,
                h_icon: std::ptr::null_mut(),
                sz_tip: [0; 128],
            };
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            let _ = DestroyWindow(hwnd);
        }
    }

    unsafe fn show_context_menu(hwnd: *mut c_void) {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let svc = nr_core::win_service::query_service();
        let status_label = if svc.installed && svc.running {
            "وضعیت: سرویس فعال است (Running)"
        } else if svc.installed {
            "وضعیت: سرویس متوقف است"
        } else {
            "وضعیت: حالت پرتابل"
        };

        let s_open = wide("باز کردن NR Remote Desktop");
        let s_status = wide(status_label);
        let s_restart = wide("شروع / راه‌اندازی مجدد سرویس");
        let s_stop = wide("توقف سرویس");
        let s_exit = wide("خروج کامل و بستن سرویس (Kill)");

        AppendMenuW(menu, MF_STRING, ID_OPEN, s_open.as_ptr());
        AppendMenuW(menu, MF_STRING | MF_GRAYED, ID_STATUS, s_status.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        if svc.installed {
            AppendMenuW(menu, MF_STRING, ID_RESTART_SVC, s_restart.as_ptr());
            AppendMenuW(menu, MF_STRING, ID_STOP_SVC, s_stop.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        }
        AppendMenuW(menu, MF_STRING, ID_EXIT_KILL, s_exit.as_ptr());

        let mut pt = Point { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        ) as usize;
        DestroyMenu(menu);

        match chosen {
            ID_OPEN => open_main_ui(),
            ID_RESTART_SVC => {
                std::thread::spawn(|| service_control_elevated("restart"));
            }
            ID_STOP_SVC => {
                std::thread::spawn(|| service_control_elevated("stop"));
            }
            ID_EXIT_KILL => full_exit_and_kill_service(hwnd),
            _ => {}
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: *mut c_void,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_USER_TRAY => {
                let ev = (l_param & 0xFFFF) as u32;
                if ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU {
                    show_context_menu(hwnd);
                } else if ev == WM_LBUTTONDBLCLK {
                    open_main_ui();
                }
                0
            }
            WM_COMMAND => {
                let id = w_param & 0xFFFF;
                if id == ID_OPEN {
                    open_main_ui();
                } else if id == ID_EXIT_KILL {
                    full_exit_and_kill_service(hwnd);
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }

    unsafe {
        // Single-instance mutex so we never show two tray icons
        let mtx_name = wide("Local\\NRRemoteDesktopTrayMutex");
        let mtx = CreateMutexW(std::ptr::null(), 0, mtx_name.as_ptr());
        if !mtx.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(mtx);
            return;
        }

        let hinst = GetModuleHandleW(std::ptr::null());
        let cls_name = wide("NRTrayWindowClass");
        let icon = LoadIconW(hinst, 1usize as *const u16);

        let wc = WndClassW {
            style: 0,
            lpfn_wnd_proc: Some(wnd_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: hinst,
            h_icon: icon,
            h_cursor: std::ptr::null_mut(),
            hbr_background: std::ptr::null_mut(),
            lpsz_menu_name: std::ptr::null(),
            lpsz_class_name: cls_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            cls_name.as_ptr(),
            wide("NR Tray").as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            if !mtx.is_null() {
                CloseHandle(mtx);
            }
            return;
        }

        let mut tip = [0u16; 128];
        let tip_txt: Vec<u16> = "NR Remote Desktop".encode_utf16().collect();
        for (i, ch) in tip_txt.iter().take(127).enumerate() {
            tip[i] = *ch;
        }

        let nid = NotifyIconDataW {
            cb_size: std::mem::size_of::<NotifyIconDataW>() as u32,
            h_wnd: hwnd,
            u_id: 1,
            u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            u_callback_message: WM_USER_TRAY,
            h_icon: icon,
            sz_tip: tip,
        };
        let _ = Shell_NotifyIconW(NIM_ADD, &nid);

        let mut msg = Msg {
            hwnd: std::ptr::null_mut(),
            message: 0,
            w_param: 0,
            l_param: 0,
            time: 0,
            pt: Point { x: 0, y: 0 },
            l_private: 0,
        };
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        if !mtx.is_null() {
            CloseHandle(mtx);
        }
    }
}

#[cfg(not(windows))]
pub fn run_tray_loop() {}

/// Spawn the system tray companion in the background (single-instance safe via Win32 mutex).
pub fn ensure_tray_running() {
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            let mut cmd = std::process::Command::new(exe);
            crate::apply_no_window(&mut cmd);
            cmd.arg("--tray");
            let _ = cmd.spawn();
        }
    }
}
