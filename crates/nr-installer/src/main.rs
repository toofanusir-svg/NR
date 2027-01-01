//! Native self-extracting Windows/Linux installer for NR User & Admin clients.
//!
//! Trailer format appended at the end of the installer executable:
//!   [payload bytes: mode_len(4) + mode + count(4) + {name_len(4)+name+data_len(8)+data}*]
//!   [payload_sha256 (32 bytes)]
//!   [payload_len (8 bytes LE)]
//!   [magic (8 bytes: "NRINST01")]
//!
//! Supports:
//!   --pack <base_exe> <out_exe> <user|admin> <file1> <file2> ...
//!   --install-dir <path>
//!   --server-url <url>
//!   --silent | /S
//!   --register-service
//!   --no-shortcut
//!   --uninstall

use nr_crypto::rand::random_uuid_v4;
use nr_crypto::sha256::sha256;
use nr_proto::json::Json;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const MAGIC: &[u8; 8] = b"NRINST01";
const TRAILER_LEN: u64 = 32 + 8 + 8;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.get(1).map(|s| s.as_str()) == Some("--pack") {
        if args.len() < 6 {
            eprintln!("Usage: nr-installer --pack <base_exe> <out_exe> <user|admin> <files...>");
            std::process::exit(1);
        }
        let base = Path::new(&args[2]);
        let out = Path::new(&args[3]);
        let mode = &args[4];
        let files: Vec<&str> = args[5..].iter().map(|s| s.as_str()).collect();
        if let Err(e) = pack_installer(base, out, mode, &files) {
            eprintln!("Pack failed: {e}");
            std::process::exit(1);
        }
        println!("Packed {mode} installer -> {}", out.display());
        return;
    }

    let mut install_dir: Option<PathBuf> = None;
    let default_server = option_env!("NR_DEFAULT_SERVER_URL").unwrap_or("https://192.168.0.1:4444");
    let mut server_url = default_server.to_owned();
    let mut server_url_set = false;
    let mut allow_insecure_tls: Option<bool> = None;
    let mut silent = false;
    let mut register_service = false;
    let mut create_shortcut = true;
    let mut uninstall = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("nr-installer {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--silent" | "/S" | "/s" => silent = true,
            "--register-service" => register_service = true,
            "--no-shortcut" => create_shortcut = false,
            "--allow-insecure-tls" => allow_insecure_tls = Some(true),
            "--uninstall" => uninstall = true,
            "--install-dir" if i + 1 < args.len() => {
                install_dir = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--server-url" if i + 1 < args.len() => {
                server_url = args[i + 1].trim_end_matches('/').to_owned();
                server_url_set = true;
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let (mode, entries) = match read_embedded_payload() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
    };

    let default_dir = default_install_dir(&mode);
    let target_dir = install_dir.unwrap_or(default_dir);

    if uninstall {
        uninstall_from(&target_dir, &mode);
        return;
    }

    if !silent {
        println!("====================================================");
        println!("  NR Remote Desktop Installer (mode: {mode})");
        println!("  Version: {}", env!("CARGO_PKG_VERSION"));
        println!("  Target:  {}", target_dir.display());
        println!("  Server:  {server_url}");
        println!("====================================================");
    }

    if let Err(e) = fs::create_dir_all(&target_dir) {
        eprintln!("Failed to create {}: {e}", target_dir.display());
        std::process::exit(1);
    }

    for (name, bytes) in &entries {
        let dest = target_dir.join(name);
        if let Err(e) = fs::write(&dest, bytes) {
            eprintln!("Failed writing {}: {e}", dest.display());
            std::process::exit(1);
        }
        if !silent {
            println!("  [+] Installed {name} ({} bytes)", bytes.len());
        }
    }

    let cfg_path = target_dir.join("config.json");
    // If a config.json sits beside the installer executable, import/copy it into the install directory!
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let mut imported_sibling_cfg = false;
    if let Some(ref ed) = exe_dir {
        let sibling_cfg = ed.join("config.json");
        if sibling_cfg.exists() && sibling_cfg != cfg_path {
            if let Ok(raw) = fs::read_to_string(&sibling_cfg) {
                let clean = raw.trim_start_matches('\u{feff}');
                if nr_proto::json::parse(clean).is_ok() {
                    let _ = fs::write(&cfg_path, clean.as_bytes());
                    imported_sibling_cfg = true;
                    if !silent {
                        println!("  [+] Imported config.json from installer folder -> {}", cfg_path.display());
                    }
                }
            }
        }
    }

    let mut cfg = fs::read_to_string(&cfg_path)
        .ok()
        .and_then(|raw| nr_proto::json::parse(&raw).ok())
        .unwrap_or_else(Json::obj);
    cfg.set("mode", Json::from(mode.as_str()));
    if server_url_set
        || (!imported_sibling_cfg
            && (cfg.get_str("server_url").unwrap_or("").is_empty()
                || cfg.get_str("server_url") == Some("http://127.0.0.1:8080")))
    {
        cfg.set("server_url", Json::from(server_url.as_str()));
    }
    if cfg.get_str("device_uid").unwrap_or("").is_empty() {
        cfg.set("device_uid", Json::from(random_uuid_v4()));
    }
    cfg.set("current_version", Json::from(env!("CARGO_PKG_VERSION")));
    if cfg.get("unattended_enabled").is_none() {
        cfg.set("unattended_enabled", Json::from(false));
    }
    if cfg.get("auto_update").is_none() {
        cfg.set("auto_update", Json::from(true));
    }
    if let Some(ins) = allow_insecure_tls {
        cfg.set("allow_insecure_tls", Json::from(ins));
    } else if cfg.get("allow_insecure_tls").is_none() {
        cfg.set("allow_insecure_tls", Json::from(false));
    }
    let _ = fs::write(&cfg_path, cfg.to_pretty_string());
    #[cfg(windows)]
    {
        let _ = Command::new("icacls")
            .args([&cfg_path.display().to_string(), "/grant", "*S-1-5-32-545:M"])
            .output();
    }

    if register_service {
        let svc = target_dir.join(if cfg!(windows) { "nr-service.exe" } else { "nr-service" });
        if svc.exists() {
            let _ = Command::new(&svc).arg("--install-service").status();
        }
    }

    #[cfg(windows)]
    if create_shortcut {
        let exe_name = "nr-client.exe";
        let shortcut_name = if mode == "admin" { "NR Admin.lnk" } else { "NR User.lnk" };
        let target_exe = target_dir.join(exe_name);
        let ps = format!(
            "$ws=New-Object -ComObject WScript.Shell; $s=$ws.CreateShortcut([Environment]::GetFolderPath('Desktop')+'\\{shortcut_name}'); $s.TargetPath='{}'; $s.Arguments='--mode {mode}'; $s.WorkingDirectory='{}'; $s.IconLocation='{},0'; $s.Save()",
            target_exe.display(),
            target_dir.display(),
            target_exe.display()
        );
        let _ = Command::new("powershell").args(["-NoProfile", "-Command", &ps]).status();
    }

    println!("Installation complete: {} (mode={mode})", target_dir.display());
    if !silent {
        let client_exe = target_dir.join(if cfg!(windows) { "nr-client.exe" } else { "nr-client" });
        if client_exe.exists() {
            let _ = Command::new(&client_exe).args(["--mode", &mode]).spawn();
        }
    }
}

fn default_install_dir(mode: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| r"C:\Program Files".to_owned());
        let folder = if mode == "admin" { "NR-Admin" } else { "NR-User" };
        PathBuf::from(base).join(folder)
    }
    #[cfg(not(windows))]
    {
        let folder = if mode == "admin" { "nr-admin" } else { "nr-user" };
        PathBuf::from("/opt").join(folder)
    }
}

fn uninstall_from(dir: &Path, mode: &str) {
    let svc = dir.join(if cfg!(windows) { "nr-service.exe" } else { "nr-service" });
    if svc.exists() {
        let _ = Command::new(&svc).arg("--uninstall-service").status();
    }
    if dir.exists() {
        let _ = fs::remove_dir_all(dir);
    }
    println!("Uninstalled NR ({mode}) from {}", dir.display());
}

fn pack_installer(base: &Path, out: &Path, mode: &str, files: &[&str]) -> Result<(), String> {
    let mut base_bytes = fs::read(base).map_err(|e| format!("read base exe: {e}"))?;
    let mut payload = Vec::new();
    payload.extend_from_slice(&(mode.len() as u32).to_le_bytes());
    payload.extend_from_slice(mode.as_bytes());
    payload.extend_from_slice(&(files.len() as u32).to_le_bytes());

    for fp in files {
        let p = Path::new(fp);
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid filename")?;
        let data = fs::read(p).map_err(|e| format!("read {fp}: {e}"))?;
        payload.extend_from_slice(&(name.len() as u32).to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(&(data.len() as u64).to_le_bytes());
        payload.extend_from_slice(&data);
    }

    let hash = sha256(&payload);
    base_bytes.extend_from_slice(&payload);
    base_bytes.extend_from_slice(&hash);
    base_bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    base_bytes.extend_from_slice(MAGIC);

    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut f = File::create(out).map_err(|e| e.to_string())?;
    f.write_all(&base_bytes).map_err(|e| e.to_string())?;
    Ok(())
}

fn read_embedded_payload() -> Result<(String, Vec<(String, Vec<u8>)>), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut f = File::open(&exe).map_err(|e| e.to_string())?;
    let file_len = f.metadata().map_err(|e| e.to_string())?.len();
    if file_len < TRAILER_LEN {
        return Err("No embedded NR installer payload found. Build via scripts/build-release.ps1".to_owned());
    }
    f.seek(SeekFrom::End(-(TRAILER_LEN as i64))).map_err(|e| e.to_string())?;
    let mut trailer = [0u8; 48];
    f.read_exact(&mut trailer).map_err(|e| e.to_string())?;
    if &trailer[40..48] != MAGIC {
        return Err("Invalid installer trailer magic (unpacked stub binary)".to_owned());
    }
    let expected_hash: [u8; 32] = trailer[0..32].try_into().unwrap();
    let payload_len = u64::from_le_bytes(trailer[32..40].try_into().unwrap());
    if file_len < TRAILER_LEN + payload_len {
        return Err("Corrupted installer payload length".to_owned());
    }

    f.seek(SeekFrom::End(-((TRAILER_LEN + payload_len) as i64)))
        .map_err(|e| e.to_string())?;
    let mut payload = vec![0u8; payload_len as usize];
    f.read_exact(&mut payload).map_err(|e| e.to_string())?;

    let actual_hash = sha256(&payload);
    if !nr_crypto::constant_time_eq(&expected_hash, &actual_hash) {
        return Err("Installer integrity check (SHA-256) FAILED!".to_owned());
    }

    let mut pos = 0usize;
    let take_u32 = |buf: &[u8], pos: &mut usize| -> Result<u32, String> {
        if *pos + 4 > buf.len() {
            return Err("truncated payload u32".to_owned());
        }
        let v = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().unwrap());
        *pos += 4;
        Ok(v)
    };
    let take_u64 = |buf: &[u8], pos: &mut usize| -> Result<u64, String> {
        if *pos + 8 > buf.len() {
            return Err("truncated payload u64".to_owned());
        }
        let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
        *pos += 8;
        Ok(v)
    };

    let mode_len = take_u32(&payload, &mut pos)? as usize;
    let mode = String::from_utf8(payload[pos..pos + mode_len].to_vec()).map_err(|_| "bad mode utf8")?;
    pos += mode_len;

    let count = take_u32(&payload, &mut pos)? as usize;
    let mut files = Vec::with_capacity(count);
    for _ in 0..count {
        let name_len = take_u32(&payload, &mut pos)? as usize;
        let name = String::from_utf8(payload[pos..pos + name_len].to_vec())
            .map_err(|_| "bad name utf8")?;
        pos += name_len;
        let data_len = take_u64(&payload, &mut pos)? as usize;
        if pos + data_len > payload.len() {
            return Err("truncated embedded file".to_owned());
        }
        let data = payload[pos..pos + data_len].to_vec();
        pos += data_len;
        files.push((name, data));
    }
    Ok((mode, files))
}
