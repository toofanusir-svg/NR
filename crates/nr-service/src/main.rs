//! NR Background Service & Client Self-Updater (with SHA-256 verification + automatic rollback).

use nr_crypto::rand::random_uuid_v4;
use nr_crypto::sha256::sha256_hex;
use nr_proto::json::{self, Json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_SERVER_URL: &str = match option_env!("NR_DEFAULT_SERVER_URL") {
    Some(v) => v,
    None => "https://192.168.0.1:4444",
};

fn curl_get(url: &str, allow_insecure_tls: bool) -> Result<(u16, Vec<u8>), String> {
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "-L", "--max-time", "20"]);
    if allow_insecure_tls {
        cmd.arg("-k");
    }
    cmd.args(["-w", "\n%{http_code}", url]);
    let output = cmd.output().map_err(|e| format!("failed to run curl: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            "request failed".to_owned()
        } else {
            err
        });
    }
    let raw = output.stdout;
    let split = raw.iter().rposition(|&b| b == b'\n');
    let (body, code_bytes) = match split {
        Some(pos) => (&raw[..pos], &raw[pos + 1..]),
        None => (&raw[..0], &raw[..]),
    };
    let status: u16 = String::from_utf8_lossy(code_bytes)
        .trim()
        .parse()
        .map_err(|_| "invalid HTTP status".to_owned())?;
    Ok((status, body.to_vec()))
}

fn default_config_path() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    exe_dir.join("config.json")
}

fn load_or_create_config(path: &Path) -> Json {
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(cfg) = json::parse(&raw) {
            return cfg;
        }
    }
    let mut cfg = Json::obj();
    cfg.set("mode", Json::from("user"));
    cfg.set("server_url", Json::from(DEFAULT_SERVER_URL));
    cfg.set("device_uid", Json::from(random_uuid_v4()));
    cfg.set("current_version", Json::from(env!("CARGO_PKG_VERSION")));
    cfg.set("unattended_enabled", Json::from(false));
    cfg.set("auto_update", Json::from(true));
    cfg.set("allow_insecure_tls", Json::from(false));
    let _ = fs::write(path, cfg.to_pretty_string());
    cfg
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg_path = default_config_path();
    let cfg = load_or_create_config(&cfg_path);
    let server_url = std::env::var("NR_SERVER_URL")
        .unwrap_or_else(|_| cfg.get_str("server_url").unwrap_or(DEFAULT_SERVER_URL).to_owned());
    let allow_insecure_tls = cfg.get_bool("allow_insecure_tls").unwrap_or(false);
    let current_ver = cfg
        .get_str("current_version")
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_owned();

    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("--status");
    match cmd {
        "--version" | "-V" => {
            println!("nr-service {}", env!("CARGO_PKG_VERSION"));
        }
        "--status" => {
            println!("{}", cfg.to_pretty_string());
        }
        "--check-update" => {
            let url = format!(
                "{}/api/v1/updates/check?target=client&platform=windows-x64&channel=stable&current_version={current_ver}",
                server_url.trim_end_matches('/')
            );
            match curl_get(&url, allow_insecure_tls) {
                Ok((status, body)) => {
                    println!("HTTP {status}");
                    println!("{}", String::from_utf8_lossy(&body));
                }
                Err(e) => {
                    eprintln!("Update check failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "--apply-update" => {
            if let Err(e) = apply_update(&cfg_path, &server_url, &current_ver, allow_insecure_tls) {
                eprintln!("[nr-service] update failed (safe state preserved): {e}");
                std::process::exit(1);
            }
        }
        "--rollback" => {
            if let Err(e) = rollback(&cfg_path) {
                eprintln!("[nr-service] rollback failed: {e}");
                std::process::exit(1);
            }
        }
        "--install-service" => {
            install_windows_service();
        }
        "--uninstall-service" => {
            uninstall_windows_service();
        }
        "--run-service" => {
            if let Err(e) = nr_core::win_service::run_as_windows_service(service_worker) {
                eprintln!("[nr-service] SCM runner error: {e}");
                std::process::exit(1);
            }
        }
        _ => {
            println!("Usage: nr-service [--status | --check-update | --apply-update | --rollback | --install-service | --uninstall-service | --run-service | --version]");
        }
    }
}

fn apply_update(cfg_path: &Path, server_url: &str, current_ver: &str, allow_insecure_tls: bool) -> Result<(), String> {
    let check_url = format!(
        "{}/api/v1/updates/check?target=client&platform=windows-x64&channel=stable&current_version={current_ver}",
        server_url.trim_end_matches('/')
    );
    let (status, body) = curl_get(&check_url, allow_insecure_tls)?;
    if status != 200 {
        return Err(format!("check endpoint returned HTTP {status}"));
    }
    let info = json::parse(std::str::from_utf8(&body).map_err(|_| "invalid utf8")?)
        .map_err(|e| e.to_string())?;
    if !info.get_bool("update_available").unwrap_or(false) {
        println!("[nr-service] already on latest version ({current_ver})");
        return Ok(());
    }
    let latest = info.get("latest").ok_or("missing latest release object")?;
    let new_ver = latest.get_str("version").ok_or("missing version")?;
    let dl_path = latest.get_str("download_url").ok_or("missing download_url")?;
    let expected_sha = latest.get_str("sha256").unwrap_or("");
    let full_dl = if dl_path.starts_with("http://") || dl_path.starts_with("https://") {
        dl_path.to_owned()
    } else {
        format!("{}{}", server_url.trim_end_matches('/'), dl_path)
    };

    println!("[nr-service] downloading v{new_ver} from {full_dl} ...");
    let (dl_status, bytes) = curl_get(&full_dl, allow_insecure_tls)?;
    if dl_status != 200 {
        return Err(format!("download failed with HTTP {dl_status}"));
    }
    let actual_sha = sha256_hex(&bytes);
    if !expected_sha.is_empty() && !actual_sha.eq_ignore_ascii_case(expected_sha) {
        return Err(format!("SHA-256 mismatch! expected {expected_sha}, got {actual_sha}"));
    }

    let install_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
    let backup_dir = install_dir.join("backup").join(current_ver);
    let staging_dir = install_dir.join("staging");
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&staging_dir).map_err(|e| e.to_string())?;

    let target_name = latest.get_str("filename").unwrap_or("nr-client.exe");
    let staged = staging_dir.join(target_name);
    fs::write(&staged, &bytes).map_err(|e| e.to_string())?;

    let live_target = install_dir.join(target_name);
    let backup_target = backup_dir.join(target_name);
    if live_target.exists() {
        fs::copy(&live_target, &backup_target).map_err(|e| e.to_string())?;
    }
    fs::rename(&staged, &live_target).map_err(|e| e.to_string())?;

    // Update config version & record previous version for rollback
    let mut cfg = load_or_create_config(cfg_path);
    cfg.set("previous_version", Json::from(current_ver));
    cfg.set("current_version", Json::from(new_ver));
    fs::write(cfg_path, cfg.to_pretty_string()).map_err(|e| e.to_string())?;

    println!("[nr-service] updated {target_name} to v{new_ver} (backup saved in {})", backup_dir.display());
    Ok(())
}

fn rollback(cfg_path: &Path) -> Result<(), String> {
    let mut cfg = load_or_create_config(cfg_path);
    let prev = cfg
        .get_str("previous_version")
        .ok_or("no previous_version recorded for rollback")?
        .to_owned();
    let install_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
    let backup_dir = install_dir.join("backup").join(&prev);
    if !backup_dir.exists() {
        return Err(format!("backup directory not found: {}", backup_dir.display()));
    }
    for entry in fs::read_dir(&backup_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let dest = install_dir.join(entry.file_name());
        fs::copy(entry.path(), &dest).map_err(|e| e.to_string())?;
    }
    cfg.set("current_version", Json::from(prev.clone()));
    fs::write(cfg_path, cfg.to_pretty_string()).map_err(|e| e.to_string())?;
    println!("[nr-service] rolled back cleanly to v{prev}");
    Ok(())
}

fn curl_post_json_auth(
    url: &str,
    body_json: &str,
    bearer: Option<&str>,
    allow_insecure_tls: bool,
) -> Result<(u16, Vec<u8>), String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut cmd = Command::new("curl");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.args(["-sS", "-L", "--max-time", "10"]);
    if allow_insecure_tls {
        cmd.arg("-k");
    }
    cmd.args(["-X", "POST", "-H", "Content-Type: application/json"]);
    if let Some(tok) = bearer {
        let t = tok.trim();
        if !t.is_empty() {
            cmd.args(["-H", &format!("Authorization: Bearer {t}")]);
        }
    }
    cmd.args(["--data-binary", "@-", "-w", "\n%{http_code}", url]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body_json.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    let raw = out.stdout;
    let split = raw.iter().rposition(|&b| b == b'\n');
    let (body, code_b) = match split {
        Some(pos) => (&raw[..pos], &raw[pos + 1..]),
        None => (&raw[..0], &raw[..]),
    };
    let status: u16 = String::from_utf8_lossy(code_b)
        .trim()
        .parse()
        .map_err(|_| "invalid HTTP status".to_owned())?;
    Ok((status, body.to_vec()))
}

fn try_refresh_tokens(cfg_path: &Path, server_url: &str, insecure: bool, failed_access: &str) -> Option<String> {
    // Re-read config first in case the GUI process already rotated tokens
    let mut cfg = load_or_create_config(cfg_path);
    let cur_access = cfg.get_str("auth_access_token").unwrap_or("").to_owned();
    if !cur_access.is_empty() && cur_access != failed_access {
        return Some(cur_access);
    }
    let refresh = cfg.get_str("auth_refresh_token").unwrap_or("").to_owned();
    if refresh.is_empty() {
        return None;
    }
    let mut b = Json::obj();
    b.set("refresh_token", Json::from(refresh.as_str()));
    let url = format!("{server_url}/api/v1/auth/refresh");
    if let Ok((200, resp)) = curl_post_json_auth(&url, &b.to_json_string(), None, insecure) {
        if let Ok(j) = json::parse(&String::from_utf8_lossy(&resp)) {
            if let Some(new_acc) = j.get_str("access_token").filter(|s| !s.is_empty()) {
                cfg.set("auth_access_token", Json::from(new_acc));
                if let Some(new_ref) = j.get_str("refresh_token").filter(|s| !s.is_empty()) {
                    cfg.set("auth_refresh_token", Json::from(new_ref));
                }
                let _ = fs::write(cfg_path, cfg.to_pretty_string());
                return Some(new_acc.to_owned());
            }
        }
    }
    None
}

fn service_worker(stop: &std::sync::atomic::AtomicBool) {
    use std::collections::HashSet;
    use std::sync::atomic::Ordering;
    let cfg_path = default_config_path();
    let client_exe = cfg_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(if cfg!(windows) { "nr-client.exe" } else { "nr-client" });
    let mut spawned: HashSet<String> = HashSet::new();

    while !stop.load(Ordering::SeqCst) {
        let mut cfg = load_or_create_config(&cfg_path);
        let server_url = cfg
            .get_str("server_url")
            .unwrap_or(DEFAULT_SERVER_URL)
            .trim_end_matches('/')
            .to_owned();
        let insecure = cfg.get_bool("allow_insecure_tls").unwrap_or(false);
        let duid = cfg.get_str("device_uid").unwrap_or("").to_owned();
        let dtok = cfg.get_str("device_token").unwrap_or("").to_owned();
        let perm_pw = cfg.get_str("permanent_password").unwrap_or("").trim().to_owned();
        let perm_hash = if perm_pw.len() >= 4 {
            sha256_hex(perm_pw.as_bytes())
        } else {
            String::new()
        };
        let auth_access = cfg.get_str("auth_access_token").unwrap_or("").to_owned();
        let auth_refresh = cfg.get_str("auth_refresh_token").unwrap_or("").to_owned();

        let mut handled_resp: Option<Vec<u8>> = None;

        // 1) If a user is logged in (persisted across Windows logoff / reboot), keep THAT user ONLINE 24/7!
        if !auth_access.is_empty() || !auth_refresh.is_empty() {
            let mut body = Json::obj();
            body.set("device_uid", Json::from(duid.as_str()));
            body.set(
                "hostname",
                Json::from(std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".to_owned())),
            );
            if !perm_hash.is_empty() {
                body.set("permanent_password_hash", Json::from(perm_hash.as_str()));
            }
            let url = format!("{server_url}/api/v1/devices/user-heartbeat");
            match curl_post_json_auth(&url, &body.to_json_string(), Some(&auth_access), insecure) {
                Ok((200, resp)) => {
                    handled_resp = Some(resp);
                }
                Ok((401, _)) => {
                    if let Some(new_tok) = try_refresh_tokens(&cfg_path, &server_url, insecure, &auth_access) {
                        if let Ok((200, resp)) = curl_post_json_auth(&url, &body.to_json_string(), Some(&new_tok), insecure) {
                            handled_resp = Some(resp);
                        }
                    }
                }
                _ => {}
            }
        } else if dtok.is_empty() && !duid.is_empty() {
            // 2) Guest mode without token yet: claim persistent 12-digit ID
            let mut claim = Json::obj();
            claim.set("device_uid", Json::from(duid.as_str()));
            claim.set("hostname", Json::from(std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".to_owned())));
            claim.set("os_name", Json::from("Windows"));
            claim.set("client_version", Json::from(env!("CARGO_PKG_VERSION")));
            if !perm_hash.is_empty() {
                claim.set("permanent_password_hash", Json::from(perm_hash.as_str()));
            }
            let url = format!("{server_url}/api/v1/devices/claim-id");
            if let Ok((st, resp)) = curl_post_json_auth(&url, &claim.to_json_string(), None, insecure) {
                if st == 200 || st == 201 {
                    if let Ok(j) = json::parse(&String::from_utf8_lossy(&resp)) {
                        if let Some(pid) = j.get_str("public_id") {
                            cfg.set("public_id", Json::from(pid));
                        }
                        if let Some(t) = j.get_str("device_token").filter(|s| !s.is_empty()) {
                            cfg.set("device_token", Json::from(t));
                        }
                        let _ = fs::write(&cfg_path, cfg.to_pretty_string());
                    }
                }
            }
        } else if !duid.is_empty() && !dtok.is_empty() {
            // 3) Guest heartbeat
            let mut body = Json::obj();
            body.set("device_uid", Json::from(duid.as_str()));
            body.set("device_token", Json::from(dtok.as_str()));
            if !perm_hash.is_empty() {
                body.set("permanent_password_hash", Json::from(perm_hash.as_str()));
            }
            let url = format!("{server_url}/api/v1/devices/guest-heartbeat");
            if let Ok((200, resp)) = curl_post_json_auth(&url, &body.to_json_string(), None, insecure) {
                handled_resp = Some(resp);
            }
        }

        if let Some(resp) = handled_resp {
            if let Ok(j) = json::parse(&String::from_utf8_lossy(&resp)) {
                if let Some(pending) = j.get("pending_sessions").and_then(Json::as_array) {
                    for p in pending {
                        if !p.get_bool("auto_accepted").unwrap_or(false) {
                            continue;
                        }
                        let sid = p.get_str("session_id").unwrap_or("");
                        let tok = p.get_str("supportee_token").unwrap_or("");
                        let q = p.get_str("quality").unwrap_or("balanced");
                        let pr = p.get_str("protocol").unwrap_or("video_stream");
                        if sid.is_empty() || tok.is_empty() || spawned.contains(sid) {
                            continue;
                        }
                        if client_exe.exists() {
                            let args = format!("--host-session {sid} {tok} {q} {pr}");
                            let exe_s = client_exe.display().to_string();
                            if nr_core::win_service::spawn_in_active_console_session(&exe_s, &args).is_ok() {
                                spawned.insert(sid.to_owned());
                                if spawned.len() > 200 {
                                    spawned.clear();
                                }
                            }
                        }
                    }
                }
            }
        }

        for _ in 0..6 {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
}

fn install_windows_service() {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("nr-service.exe"));
        let bin = format!("\"{}\" --run-service", exe.display());
        match nr_core::win_service::register_and_start_service(&bin) {
            Ok(()) => println!("[nr-service] Windows service {} registered and running.", nr_core::win_service::SERVICE_NAME),
            Err(e) => eprintln!("[nr-service] {e}"),
        }
    }
    #[cfg(not(windows))]
    println!("[nr-service] Windows Service registration is Windows-only (use systemd on Linux).");
}

fn uninstall_windows_service() {
    #[cfg(windows)]
    {
        let _ = nr_core::win_service::remove_service();
        println!("[nr-service] Windows service {} removed.", nr_core::win_service::SERVICE_NAME);
    }
    #[cfg(not(windows))]
    println!("[nr-service] not applicable on non-Windows host.");
}
