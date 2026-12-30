//! OS CSPRNG wrapper (BCryptGenRandom on Windows, /dev/urandom on Unix).

use crate::CryptoError;

#[cfg(windows)]
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    let len = u32::try_from(dest.len()).map_err(|_| CryptoError::RngFailed)?;
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            dest.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(CryptoError::RngFailed)
    }
}

#[cfg(not(windows))]
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    use std::fs::File;
    use std::io::Read;
    let mut f = File::open("/dev/urandom").map_err(|_| CryptoError::RngFailed)?;
    f.read_exact(dest).map_err(|_| CryptoError::RngFailed)
}

pub fn random_bytes(len: usize) -> Result<Vec<u8>, CryptoError> {
    let mut buf = vec![0u8; len];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// Generate a UUID v4 string from OS CSPRNG.
pub fn random_uuid_v4() -> String {
    let mut b = [0u8; 16];
    let _ = fill_random(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}
