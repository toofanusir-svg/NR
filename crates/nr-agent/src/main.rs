//! NR Desktop Agent (Console / Winlogon / RDP session).
//!
//! Uses direct Win32 API bindings on Windows for:
//! - Multi-monitor geometry query (GetSystemMetrics)
//! - Screen capture to uncompressed 24-bit BMP (GDI BitBlt / GetDIBits)
//! - Cursor positioning & input injection helper

use nr_proto::json::Json;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("--sysinfo");

    match cmd {
        "--version" | "-V" => println!("nr-agent {}", env!("CARGO_PKG_VERSION")),
        "--sysinfo" => {
            let info = collect_sysinfo();
            println!("{}", info.to_pretty_string());
        }
        "--capture" => {
            let out = args.get(2).map(|s| s.as_str()).unwrap_or("capture.bmp");
            match capture_primary_bmp(out) {
                Ok((w, h, bytes)) => println!("Captured {w}x{h} ({bytes} bytes) -> {out}"),
                Err(e) => {
                    eprintln!("Capture failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            println!("Usage: nr-agent [--sysinfo | --capture <out.bmp> | --version]");
        }
    }
}

#[cfg(windows)]
fn collect_sysinfo() -> Json {
    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n_index: i32) -> i32;
    }
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const SM_XVIRTUALSCREEN: i32 = 76;
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CXVIRTUALSCREEN: i32 = 78;
    const SM_CYVIRTUALSCREEN: i32 = 79;
    const SM_CMONITORS: i32 = 80;

    let mut out = Json::obj();
    out.set("platform", Json::from("windows"));
    out.set("agent_version", Json::from(env!("CARGO_PKG_VERSION")));
    out.set(
        "hostname",
        Json::from(std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_owned())),
    );
    unsafe {
        out.set("monitors", Json::from(GetSystemMetrics(SM_CMONITORS).max(1) as i64));
        out.set("primary_width", Json::from(GetSystemMetrics(SM_CXSCREEN) as i64));
        out.set("primary_height", Json::from(GetSystemMetrics(SM_CYSCREEN) as i64));
        out.set("virtual_x", Json::from(GetSystemMetrics(SM_XVIRTUALSCREEN) as i64));
        out.set("virtual_y", Json::from(GetSystemMetrics(SM_YVIRTUALSCREEN) as i64));
        out.set("virtual_width", Json::from(GetSystemMetrics(SM_CXVIRTUALSCREEN) as i64));
        out.set("virtual_height", Json::from(GetSystemMetrics(SM_CYVIRTUALSCREEN) as i64));
    }
    out
}

#[cfg(not(windows))]
fn collect_sysinfo() -> Json {
    let mut out = Json::obj();
    out.set("platform", Json::from(std::env::consts::OS));
    out.set("agent_version", Json::from(env!("CARGO_PKG_VERSION")));
    out.set("monitors", Json::from(0i64));
    out
}

#[cfg(windows)]
fn capture_primary_bmp(path: &str) -> Result<(i32, i32, usize), String> {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n_index: i32) -> i32;
        fn GetDC(hwnd: *mut c_void) -> *mut c_void;
        fn ReleaseDC(hwnd: *mut c_void, hdc: *mut c_void) -> i32;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
        fn CreateCompatibleBitmap(hdc: *mut c_void, w: i32, h: i32) -> *mut c_void;
        fn SelectObject(hdc: *mut c_void, obj: *mut c_void) -> *mut c_void;
        fn BitBlt(
            hdc_dest: *mut c_void,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            hdc_src: *mut c_void,
            x1: i32,
            y1: i32,
            rop: u32,
        ) -> i32;
        fn GetDIBits(
            hdc: *mut c_void,
            hbm: *mut c_void,
            start: u32,
            lines: u32,
            lpv_bits: *mut c_void,
            lpbmi: *mut BitmapInfoHeader,
            usage: u32,
        ) -> i32;
        fn DeleteObject(obj: *mut c_void) -> i32;
        fn DeleteDC(hdc: *mut c_void) -> i32;
    }

    const SRCCOPY: u32 = 0x00CC_0020;

    unsafe {
        let w = GetSystemMetrics(0);
        let h = GetSystemMetrics(1);
        if w <= 0 || h <= 0 {
            return Err("invalid screen dimensions".to_owned());
        }
        let hdc_screen = GetDC(ptr::null_mut());
        if hdc_screen.is_null() {
            return Err("GetDC failed".to_owned());
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        let hbm = CreateCompatibleBitmap(hdc_screen, w, h);
        let old = SelectObject(hdc_mem, hbm);
        let ok = BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, 0, 0, SRCCOPY);
        if ok == 0 {
            SelectObject(hdc_mem, old);
            DeleteObject(hbm);
            DeleteDC(hdc_mem);
            ReleaseDC(ptr::null_mut(), hdc_screen);
            return Err("BitBlt failed (likely Session 0 or locked desktop)".to_owned());
        }

        let row_stride = ((w * 3 + 3) & !3) as usize;
        let data_size = row_stride * h as usize;
        let mut pixels = vec![0u8; data_size];
        let mut bih = BitmapInfoHeader {
            bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
            bi_width: w,
            bi_height: h,
            bi_planes: 1,
            bi_bit_count: 24,
            bi_compression: 0,
            bi_size_image: data_size as u32,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        };
        GetDIBits(hdc_mem, hbm, 0, h as u32, pixels.as_mut_ptr() as *mut c_void, &mut bih, 0);

        SelectObject(hdc_mem, old);
        DeleteObject(hbm);
        DeleteDC(hdc_mem);
        ReleaseDC(ptr::null_mut(), hdc_screen);

        let file_size = 14 + 40 + data_size;
        let mut bmp = Vec::with_capacity(file_size);
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&(file_size as u32).to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&w.to_le_bytes());
        bmp.extend_from_slice(&h.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&(data_size as u32).to_le_bytes());
        bmp.extend_from_slice(&0i32.to_le_bytes());
        bmp.extend_from_slice(&0i32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&pixels);

        std::fs::write(path, &bmp).map_err(|e| e.to_string())?;
        Ok((w, h, bmp.len()))
    }
}

#[cfg(not(windows))]
fn capture_primary_bmp(_path: &str) -> Result<(i32, i32, usize), String> {
    Err("GDI capture is Windows-only".to_owned())
}
