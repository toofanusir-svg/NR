//! Zero-dependency Win32 screen capture (GDI + GDI+ JPEG) and input injection.

use nr_proto::json::Json;

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::OnceLock;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    // Standard Windows GDI+ JPEG encoder CLSID: {557CF401-1A04-11D3-9A73-0000F81EF32E}
    const CLSID_JPEG: Guid = Guid {
        data1: 0x557C_F401,
        data2: 0x1A04,
        data3: 0x11D3,
        data4: [0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E],
    };

    #[repr(C)]
    struct GdiplusStartupInput {
        gdiplus_version: u32,
        debug_event_callback: *const c_void,
        suppress_background_thread: i32,
        suppress_external_codecs: i32,
    }

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface: *const c_void,
        add_ref: *const c_void,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct ComObject {
        vtbl: *const IUnknownVtbl,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n_index: i32) -> i32;
        fn GetDC(hwnd: *mut c_void) -> *mut c_void;
        fn ReleaseDC(hwnd: *mut c_void, hdc: *mut c_void) -> i32;
        fn SetCursorPos(x: i32, y: i32) -> i32;
        fn mouse_event(dw_flags: u32, dx: u32, dy: u32, dw_data: i32, dw_extra_info: usize);
        fn keybd_event(b_vk: u8, b_scan: u8, dw_flags: u32, dw_extra_info: usize);
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
        fn CreateCompatibleBitmap(hdc: *mut c_void, w: i32, h: i32) -> *mut c_void;
        fn SelectObject(hdc: *mut c_void, obj: *mut c_void) -> *mut c_void;
        fn SetStretchBltMode(hdc: *mut c_void, mode: i32) -> i32;
        fn StretchBlt(
            hdc_dest: *mut c_void,
            x_dest: i32,
            y_dest: i32,
            w_dest: i32,
            h_dest: i32,
            hdc_src: *mut c_void,
            x_src: i32,
            y_src: i32,
            w_src: i32,
            h_src: i32,
            rop: u32,
        ) -> i32;
        fn DeleteObject(obj: *mut c_void) -> i32;
        fn DeleteDC(hdc: *mut c_void) -> i32;
    }

    #[link(name = "gdiplus")]
    extern "system" {
        fn GdiplusStartup(
            token: *mut usize,
            input: *const GdiplusStartupInput,
            output: *mut c_void,
        ) -> i32;
        fn GdipCreateBitmapFromHBITMAP(
            hbm: *mut c_void,
            hpal: *mut c_void,
            bitmap: *mut *mut c_void,
        ) -> i32;
        fn GdipSaveImageToStream(
            image: *mut c_void,
            stream: *mut c_void,
            clsid_encoder: *const Guid,
            encoder_params: *const c_void,
        ) -> i32;
        fn GdipDisposeImage(image: *mut c_void) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CreateStreamOnHGlobal(
            hglobal: *mut c_void,
            f_delete_on_release: i32,
            ppstm: *mut *mut c_void,
        ) -> i32;
        fn GetHGlobalFromStream(pstm: *mut c_void, phglobal: *mut *mut c_void) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalLock(hmem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(hmem: *mut c_void) -> i32;
        fn GlobalSize(hmem: *mut c_void) -> usize;
    }

    const SRCCOPY: u32 = 0x00CC_0020;
    const HALFTONE: i32 = 4;
    const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
    const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
    const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
    const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
    const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
    const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
    const MOUSEEVENTF_WHEEL: u32 = 0x0800;
    const KEYEVENTF_KEYUP: u32 = 0x0002;

    static GDIP_TOKEN: OnceLock<usize> = OnceLock::new();

    fn ensure_gdiplus() -> Result<(), String> {
        if GDIP_TOKEN.get().is_some() {
            return Ok(());
        }
        let input = GdiplusStartupInput {
            gdiplus_version: 1,
            debug_event_callback: ptr::null(),
            suppress_background_thread: 0,
            suppress_external_codecs: 0,
        };
        let mut token: usize = 0;
        let status = unsafe { GdiplusStartup(&mut token, &input, ptr::null_mut()) };
        if status != 0 {
            return Err(format!("GdiplusStartup failed: {status}"));
        }
        let _ = GDIP_TOKEN.set(token);
        Ok(())
    }

    pub fn capture_screen_jpeg(max_width: i32) -> Result<(u32, u32, Vec<u8>), String> {
        ensure_gdiplus()?;
        unsafe {
            let src_w = GetSystemMetrics(0);
            let src_h = GetSystemMetrics(1);
            if src_w <= 0 || src_h <= 0 {
                return Err("invalid screen dimensions".to_owned());
            }
            let (dst_w, dst_h) = if src_w > max_width && max_width > 0 {
                let scale = max_width as f64 / src_w as f64;
                (max_width, ((src_h as f64 * scale).round() as i32).max(1))
            } else {
                (src_w, src_h)
            };

            let hdc_screen = GetDC(ptr::null_mut());
            if hdc_screen.is_null() {
                return Err("GetDC failed".to_owned());
            }
            let hdc_mem = CreateCompatibleDC(hdc_screen);
            let hbm = CreateCompatibleBitmap(hdc_screen, dst_w, dst_h);
            let old = SelectObject(hdc_mem, hbm);
            SetStretchBltMode(hdc_mem, HALFTONE);
            let ok = StretchBlt(
                hdc_mem,
                0,
                0,
                dst_w,
                dst_h,
                hdc_screen,
                0,
                0,
                src_w,
                src_h,
                SRCCOPY,
            );
            SelectObject(hdc_mem, old);
            DeleteDC(hdc_mem);
            ReleaseDC(ptr::null_mut(), hdc_screen);

            if ok == 0 {
                DeleteObject(hbm);
                return Err("StretchBlt failed (desktop locked or inaccessible)".to_owned());
            }

            let mut gp_bitmap: *mut c_void = ptr::null_mut();
            let st_bmp = GdipCreateBitmapFromHBITMAP(hbm, ptr::null_mut(), &mut gp_bitmap);
            if st_bmp != 0 || gp_bitmap.is_null() {
                DeleteObject(hbm);
                return Err(format!("GdipCreateBitmapFromHBITMAP failed: {st_bmp}"));
            }

            let mut stream: *mut c_void = ptr::null_mut();
            let hr = CreateStreamOnHGlobal(ptr::null_mut(), 1, &mut stream);
            if hr != 0 || stream.is_null() {
                GdipDisposeImage(gp_bitmap);
                DeleteObject(hbm);
                return Err(format!("CreateStreamOnHGlobal failed: {hr}"));
            }

            let st_save = GdipSaveImageToStream(gp_bitmap, stream, &CLSID_JPEG, ptr::null());
            let mut jpeg_bytes = Vec::new();
            if st_save == 0 {
                let mut hglobal: *mut c_void = ptr::null_mut();
                if GetHGlobalFromStream(stream, &mut hglobal) == 0 && !hglobal.is_null() {
                    let size = GlobalSize(hglobal);
                    let ptr_data = GlobalLock(hglobal) as *const u8;
                    if !ptr_data.is_null() && size > 0 {
                        jpeg_bytes = std::slice::from_raw_parts(ptr_data, size).to_vec();
                        GlobalUnlock(hglobal);
                    }
                }
            }

            // Release COM stream (fDeleteOnRelease=1 frees HGLOBAL automatically)
            let com = stream as *mut ComObject;
            ((*(*com).vtbl).release)(stream);
            GdipDisposeImage(gp_bitmap);
            DeleteObject(hbm);

            if st_save != 0 || jpeg_bytes.is_empty() {
                return Err(format!("JPEG encode failed: {st_save}"));
            }
            Ok((dst_w as u32, dst_h as u32, jpeg_bytes))
        }
    }

    pub fn inject_input_event(ev: &Json) {
        let kind = ev.get_str("type").unwrap_or("");
        unsafe {
            let sw = GetSystemMetrics(0).max(1) as f64;
            let sh = GetSystemMetrics(1).max(1) as f64;
            let get_xy = || -> (i32, i32) {
                let nx = ev.get_f64("x").unwrap_or(0.0).clamp(0.0, 1.0);
                let ny = ev.get_f64("y").unwrap_or(0.0).clamp(0.0, 1.0);
                ((nx * (sw - 1.0)).round() as i32, (ny * (sh - 1.0)).round() as i32)
            };

            match kind {
                "move" => {
                    let (px, py) = get_xy();
                    SetCursorPos(px, py);
                }
                "down" => {
                    let (px, py) = get_xy();
                    SetCursorPos(px, py);
                    let flag = match ev.get_u32("button").unwrap_or(0) {
                        2 => MOUSEEVENTF_RIGHTDOWN,
                        1 => MOUSEEVENTF_MIDDLEDOWN,
                        _ => MOUSEEVENTF_LEFTDOWN,
                    };
                    mouse_event(flag, 0, 0, 0, 0);
                }
                "up" => {
                    let (px, py) = get_xy();
                    SetCursorPos(px, py);
                    let flag = match ev.get_u32("button").unwrap_or(0) {
                        2 => MOUSEEVENTF_RIGHTUP,
                        1 => MOUSEEVENTF_MIDDLEUP,
                        _ => MOUSEEVENTF_LEFTUP,
                    };
                    mouse_event(flag, 0, 0, 0, 0);
                }
                "wheel" => {
                    let delta = ev.get_i64("delta").unwrap_or(0) as i32;
                    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, delta, 0);
                }
                "key" => {
                    let vk = ev.get_u32("vk").unwrap_or(0);
                    if vk > 0 && vk <= 255 {
                        let down = ev.get_bool("down").unwrap_or(false);
                        let flags = if down { 0 } else { KEYEVENTF_KEYUP };
                        keybd_event(vk as u8, 0, flags, 0);
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(windows)]
pub use win::{capture_screen_jpeg, inject_input_event};

#[cfg(not(windows))]
pub fn capture_screen_jpeg(_max_width: i32) -> Result<(u32, u32, Vec<u8>), String> {
    Err("Screen capture is supported on Windows".to_owned())
}

#[cfg(not(windows))]
pub fn inject_input_event(_ev: &Json) {}
