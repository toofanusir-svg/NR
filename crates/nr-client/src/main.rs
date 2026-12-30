//! NR Desktop Client launcher (supports both User Mode and Admin Mode).
//!
//! Serves a rich RTL Persian desktop UI on a loopback port and launches it
//! in a standalone browser app window (Edge/Chrome `--app`) when available.

use nr_core::http::{http_request, read_request, HttpResponse};
use nr_proto::json::{self, Json};
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::thread;

fn config_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("config.json")
}

fn load_config() -> Json {
    if let Ok(raw) = fs::read_to_string(config_path()) {
        if let Ok(j) = json::parse(&raw) {
            return j;
        }
    }
    let mut cfg = Json::obj();
    cfg.set("mode", Json::from("user"));
    cfg.set("server_url", Json::from("http://127.0.0.1:8080"));
    cfg.set("current_version", Json::from(env!("CARGO_PKG_VERSION")));
    cfg
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg = load_config();
    let mut mode = cfg.get_str("mode").unwrap_or("user").to_owned();
    let mut server_url = cfg
        .get_str("server_url")
        .unwrap_or("http://127.0.0.1:8080")
        .to_owned();
    let mut no_open = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("nr-client {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 1;
            }
            "--server-url" if i + 1 < args.len() => {
                server_url = args[i + 1].clone();
                i += 1;
            }
            "--no-open" => no_open = true,
            _ => {}
        }
        i += 1;
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback UI port");
    let port = listener.local_addr().unwrap().port();
    let ui_url = format!("http://127.0.0.1:{port}/");
    println!("[nr-client] mode={mode} server={server_url} ui={ui_url}");

    if !no_open {
        open_app_window(&ui_url);
    }

    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let m = mode.clone();
        let s = server_url.clone();
        thread::spawn(move || handle_ui_conn(stream, &m, &s));
    }
}

fn handle_ui_conn(mut stream: TcpStream, mode: &str, server_url: &str) {
    let Ok(Some(req)) = read_request(&mut stream, 1024 * 1024) else {
        return;
    };
    let resp = match req.path.as_str() {
        "/" => HttpResponse::html(&build_ui_html(mode, server_url)),
        "/local/config" => {
            let mut o = Json::obj();
            o.set("mode", Json::from(mode));
            o.set("server_url", Json::from(server_url));
            o.set("version", Json::from(env!("CARGO_PKG_VERSION")));
            HttpResponse::json(200, &o)
        }
        "/local/check-update" => {
            let url = format!(
                "{}/api/v1/updates/check?target=client&platform=windows-x64&channel=stable&current_version={}",
                server_url.trim_end_matches('/'),
                env!("CARGO_PKG_VERSION")
            );
            match http_request("GET", &url, None, None) {
                Ok((st, body)) => HttpResponse::new(st, "OK", "application/json; charset=utf-8", body),
                Err(e) => HttpResponse::error(500, "UPDATE_CHECK_FAILED", &e),
            }
        }
        _ => HttpResponse::error(404, "NOT_FOUND", "یافت نشد"),
    };
    let _ = resp.write_to(&mut stream);
}

fn open_app_window(url: &str) {
    #[cfg(windows)]
    {
        let edge_candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        ];
        for edge in edge_candidates {
            if std::path::Path::new(edge).exists() {
                let _ = Command::new(edge).arg(format!("--app={url}")).spawn();
                return;
            }
        }
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn build_ui_html(mode: &str, server_url: &str) -> String {
    let title = if mode == "admin" {
        "NR Admin Client — نرم‌افزار مدیر"
    } else {
        "NR User Client — نرم‌افزار کاربر"
    };
    let admin_block = if mode == "admin" {
        r#"<div class="card"><h3>ابزارهای مدیریتی (Admin Mode)</h3><p class="muted">مشاهده کاربران زنده، مصرف سهمیه و اتصال مستقیم به دستگاه‌های مجاز.</p><button onclick="loadUsers()">بارگذاری لیست کاربران</button><div id="adminUsers" style="margin-top:10px"></div></div>"#
    } else {
        ""
    };
    format!(
        r##"<!doctype html>
<html lang="fa" dir="rtl">
<head><meta charset="UTF-8"><title>{title}</title>
<style>
  body {{ margin:0; font-family:system-ui,Tahoma,sans-serif; background:#0b1220; color:#e6edf7; padding:24px; }}
  .wrap {{ max-width:920px; margin:0 auto; }}
  .card {{ background:#131d31; border:1px solid #24334d; border-radius:14px; padding:18px; margin-bottom:14px; }}
  .row {{ display:flex; gap:10px; flex-wrap:wrap; align-items:center; }}
  .muted {{ color:#93a4be; font-size:13px; }}
  input, select, button {{ font-family:inherit; padding:9px 12px; border-radius:8px; border:1px solid #24334d; background:#0e1729; color:#e6edf7; }}
  button {{ background:#38bdf8; color:#062033; font-weight:700; border:none; cursor:pointer; }}
  button.sec {{ background:#1e2d47; color:#e6edf7; border:1px solid #24334d; }}
  .idbox {{ font-size:28px; font-weight:800; letter-spacing:3px; direction:ltr; color:#38bdf8; }}
</style></head>
<body><div class="wrap">
  <div class="row" style="justify-content:space-between;margin-bottom:12px">
    <div><h1 style="margin:0">{title}</h1><div class="muted">نسخه {ver} • سرور: {server_url}</div></div>
    <button class="sec" onclick="checkUpdate()">بررسی آپدیت</button>
  </div>
  <div class="card">
    <h3>شناسه ثابت ۱۲ رقمی و اتصال</h3>
    <div class="row" style="justify-content:space-between">
      <div><div class="muted">شناسه شما (پس از ورود نمایش داده می‌شود)</div><div class="idbox" id="myId">--- --- --- ---</div></div>
      <div><span id="liveBadge" class="muted">وضعیت: آفلاین</span></div>
    </div>
    <hr style="border-color:#24334d;margin:14px 0">
    <div class="row">
      <input id="email" placeholder="ایمیل حساب کاربری" />
      <input id="pass" type="password" placeholder="رمز عبور" />
      <button onclick="login()">ورود به سرور</button>
    </div>
  </div>
  <div class="card">
    <h3>اتصال به دستگاه مقصد</h3>
    <div class="row">
      <input id="peerId" placeholder="شناسه ۱۲ رقمی مقصد" maxlength="12" style="direction:ltr" />
      <select id="quality">
        <option value="balanced">متعادل (Balanced)</option>
        <option value="speed_priority">اولویت سرعت</option>
        <option value="quality_priority">اولویت کیفیت</option>
      </select>
      <select id="zoom"><option>Fit</option><option>100%</option><option>125%</option><option>150%</option><option>200%</option></select>
      <button onclick="connectPeer()">شروع نشست ریموت</button>
    </div>
    <div id="connOut" class="muted" style="margin-top:10px"></div>
  </div>
  {admin_block}
</div>
<script>
const SERVER = {server_json};
let TOKEN = '';
async function login() {{
  const r = await fetch(SERVER + '/api/v1/auth/login', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{identifier:email.value,password:pass.value,device_fingerprint:'nr-desktop'}})}});
  const d = await r.json();
  if (!r.ok) {{ connOut.textContent = (d.error && d.error.message) || 'خطا در ورود'; return; }}
  TOKEN = d.access_token;
  myId.textContent = (d.public_id || 'ADMIN-ACCOUNT').replace(/(\d{{3}})(?=\d)/g, '$1 ');
  liveBadge.textContent = 'وضعیت: Live (متصل به سرور)';
  connOut.textContent = 'ورود موفق بود.';
}}
async function connectPeer() {{
  if (!TOKEN) {{ connOut.textContent = 'ابتدا وارد حساب خود شوید.'; return; }}
  const r = await fetch(SERVER + '/api/v1/sessions/request', {{method:'POST', headers:{{'Content-Type':'application/json','Authorization':'Bearer '+TOKEN}}, body:JSON.stringify({{target_public_id:peerId.value, quality:quality.value}})}});
  const d = await r.json();
  connOut.textContent = r.ok ? ('تیکت امن نشست صادر شد | Relay: ' + d.ticket.relay_id + ' | Session: ' + d.ticket.session_id.slice(0,12)) : ((d.error && d.error.message) || 'خطا');
}}
async function loadUsers() {{
  if (!TOKEN) return;
  const r = await fetch(SERVER + '/api/v1/users', {{headers:{{'Authorization':'Bearer '+TOKEN}}}});
  const d = await r.json();
  document.getElementById('adminUsers').innerHTML = (d.items||[]).map(u=>'<div>'+u.public_id+' — '+u.presence+'</div>').join('') || 'کاربری یافت نشد';
}}
async function checkUpdate() {{
  const r = await fetch('/local/check-update');
  const d = await r.json();
  alert(d.update_available ? ('نسخه جدید موجود است: ' + d.latest.version) : 'شما روی آخرین نسخه هستید.');
}}
</script></body></html>"##,
        ver = env!("CARGO_PKG_VERSION"),
        server_json = Json::from(server_url).to_json_string()
    )
}
