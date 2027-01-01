//! Complete CLI for NR Root Admin — covers every action available in the Web Admin Panel.
//!
//! Talks to the live `nr-server` REST API via `curl` (supports HTTPS & `-k/--insecure`),
//! persists login session token in `~/.nr-cli.json` (or `NR_CLI_CONFIG`), and provides
//! direct local `root-info` / offline `--data-dir` guidance.

use nr_proto::json::{self, Json};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Clone)]
struct CliConfig {
    path: PathBuf,
    server_url: String,
    token: String,
    insecure: bool,
    json_out: bool,
}

fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("NR_CLI_CONFIG") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_owned());
    PathBuf::from(home).join(".nr-cli.json")
}

fn load_config() -> CliConfig {
    let path = config_path();
    let j = fs::read_to_string(&path)
        .ok()
        .and_then(|s| json::parse(&s).ok())
        .unwrap_or_else(Json::obj);
    let server_url = std::env::var("NR_SERVER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| j.get_str("server_url").map(|s| s.to_owned()))
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
    let token = std::env::var("NR_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| j.get_str("token").map(|s| s.to_owned()))
        .unwrap_or_default();
    let insecure = j.get_bool("insecure").unwrap_or(false);
    CliConfig {
        path,
        server_url: server_url.trim_end_matches('/').to_owned(),
        token,
        insecure,
        json_out: false,
    }
}

fn save_config(cfg: &CliConfig) {
    let mut j = Json::obj();
    j.set("server_url", Json::from(cfg.server_url.as_str()));
    j.set("token", Json::from(cfg.token.as_str()));
    j.set("insecure", Json::from(cfg.insecure));
    let _ = fs::write(&cfg.path, j.to_pretty_string());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&cfg.path, fs::Permissions::from_mode(0o600));
    }
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        if let Some(v) = args[i].strip_prefix(&format!("{name}=")) {
            return Some(v.to_owned());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn positional(args: &[String], start: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = start;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") {
            if matches!(
                a.as_str(),
                "--server"
                    | "--token"
                    | "--email"
                    | "--password"
                    | "--old"
                    | "--new"
                    | "--totp"
                    | "--code"
                    | "--name"
                    | "--full-name"
                    | "--phone"
                    | "--telegram"
                    | "--reseller"
                    | "--admin"
                    | "--max-admins"
                    | "--max-live"
                    | "--max-sessions"
                    | "--active"
                    | "--presence"
                    | "--min-version"
                    | "--lockout-attempts"
                    | "--lockout-seconds"
                    | "--max-file-bytes"
                    | "--file"
                    | "--filename"
                    | "--version"
            ) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if a == "-k" {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out
}

fn api_call(
    cfg: &CliConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
    auth: bool,
) -> Result<(u16, Json), String> {
    let url = format!("{}{path}", cfg.server_url.trim_end_matches('/'));
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "-L", "--max-time", "30"]);
    if cfg.insecure {
        cmd.arg("-k");
    }
    cmd.args(["-X", method, "-H", "Accept: application/json"]);
    if auth && !cfg.token.is_empty() {
        cmd.args(["-H", &format!("Authorization: Bearer {}", cfg.token)]);
    }
    if body.is_some() {
        cmd.args(["-H", "Content-Type: application/json", "--data-binary", "@-"]);
        cmd.stdin(Stdio::piped());
    }
    cmd.args(["-w", "\n%{http_code}", &url]);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("failed to run curl: {e}"))?;
    if let Some(b) = body {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b.as_bytes());
        }
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    let raw = out.stdout;
    let split = raw.iter().rposition(|&b| b == b'\n');
    let (body_b, code_b) = match split {
        Some(pos) => (&raw[..pos], &raw[pos + 1..]),
        None => (&raw[..0], &raw[..]),
    };
    let status: u16 = String::from_utf8_lossy(code_b)
        .trim()
        .parse()
        .map_err(|_| "invalid HTTP status".to_owned())?;
    let text = String::from_utf8_lossy(body_b);
    let parsed = json::parse(&text).unwrap_or_else(|_| {
        let mut o = Json::obj();
        o.set("raw", Json::from(text.trim()));
        o
    });
    Ok((status, parsed))
}

fn api_upload_file(cfg: &CliConfig, filename: &str, file_path: &str) -> Result<(u16, Json), String> {
    let url = format!(
        "{}/api/v1/updates/upload?filename={filename}",
        cfg.server_url.trim_end_matches('/')
    );
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "-L", "--max-time", "120"]);
    if cfg.insecure {
        cmd.arg("-k");
    }
    cmd.args([
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Bearer {}", cfg.token),
        "-H",
        "Content-Type: application/octet-stream",
        "--data-binary",
        &format!("@{file_path}"),
        "-w",
        "\n%{http_code}",
        &url,
    ]);
    let out = cmd.output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    let raw = out.stdout;
    let split = raw.iter().rposition(|&b| b == b'\n');
    let (body_b, code_b) = match split {
        Some(pos) => (&raw[..pos], &raw[pos + 1..]),
        None => (&raw[..0], &raw[..]),
    };
    let status: u16 = String::from_utf8_lossy(code_b).trim().parse().unwrap_or(500);
    let parsed = json::parse(&String::from_utf8_lossy(body_b)).unwrap_or_else(|_| Json::obj());
    Ok((status, parsed))
}

fn print_result(cfg: &CliConfig, status: u16, j: &Json) {
    if status >= 400 {
        let msg = j
            .get("error")
            .and_then(|e| e.get_str("message"))
            .unwrap_or("request failed");
        let code = j
            .get("error")
            .and_then(|e| e.get_str("code"))
            .unwrap_or("ERROR");
        eprintln!("[HTTP {status}] {code}: {msg}");
        std::process::exit(1);
    }
    let _ = cfg;
    println!("{}", j.to_pretty_string());
}

fn print_table(items: &[Json], cols: &[(&str, &str)]) {
    if items.is_empty() {
        println!("(empty)");
        return;
    }
    let header: Vec<&str> = cols.iter().map(|(h, _)| *h).collect();
    println!("{}", header.join("\t"));
    for it in items {
        let vals: Vec<String> = cols
            .iter()
            .map(|(_, k)| match it.get(k) {
                Some(Json::String(s)) => s.clone(),
                Some(Json::Number(n)) => {
                    if n.fract() == 0.0 {
                        format!("{}", *n as i64)
                    } else {
                        format!("{n}")
                    }
                }
                Some(Json::Bool(b)) => b.to_string(),
                _ => "-".to_owned(),
            })
            .collect();
        println!("{}", vals.join("\t"));
    }
}

fn print_help() {
    println!(
        r#"NR Root Admin CLI v{}
Global flags: --server <url> | -k / --insecure | --token <jwt> | --json

Commands:
  login --email <e> --password <p> [--totp <code>]
  logout
  root-info                          Show initial NR_ROOT_EMAIL / NR_ROOT_PASSWORD from /etc/nr/nr.env
  stats                              Dashboard overview statistics

  me                                 Show current profile
  me update [--full-name <n>] [--phone <p>] [--telegram <t>]
  me password --old <old> --new <new>
  me totp-setup
  me totp-enable --code <code>
  me sessions

  resellers list | get <id> | rotate-code <id>
  resellers create --name <n> --email <e> --password <p> [--max-admins 5] [--max-live 100] [--max-sessions 20]
  resellers update <id> [--name <n>] [--email <e>] [--password <p>] [--max-admins N] [--max-live N] [--max-sessions N] [--active true|false]
  resellers delete <id> [--force]

  admins list | get <id> | rotate-code <id>
  admins create --reseller <name|email|id|root> --name <n> --email <e> --password <p> [--max-live 20] [--max-sessions 5]
  admins update <id> [--name <n>] [--email <e>] [--password <p>] [--reseller <r>] [--max-live N] [--max-sessions N] [--active true|false]
  admins delete <id>

  users list [--presence live|offline] | get <id>
  users create --admin <name|email|id|root> --name <n> --email <e> --password <p>
  users update <id> [--name <n>] [--email <e>] [--password <p>] [--admin <a>] [--active true|false]
  users delete <id>

  devices list
  sessions list | terminate <id>
  relays list

  bans list
  bans unban <ip|email|id|all>
  audit list

  settings get
  settings set [--min-version <v>] [--lockout-attempts N] [--lockout-seconds N] [--max-file-bytes N]

  updates check | apply | status | releases | fetch-clients
  updates upload --file <path> [--filename <name>]
  downloads list

Offline/Emergency server flags (run directly on server):
  sudo /opt/nr/bin/nr-server --data-dir /var/lib/nr --list-bans
  sudo /opt/nr/bin/nr-server --data-dir /var/lib/nr --unban <ip|email|id|all>
  sudo /opt/nr/bin/nr-server --data-dir /var/lib/nr --root-info
  sudo /opt/nr/bin/nr-server --data-dir /var/lib/nr --reset-root-password '<NewPass10+>'
"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || has_flag(&args, "--help") || has_flag(&args, "-h") || args[1] == "help" {
        print_help();
        return;
    }
    if args[1] == "--version" || args[1] == "-V" {
        println!("nr-cli {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let mut cfg = load_config();
    if let Some(s) = flag_val(&args, "--server") {
        cfg.server_url = s.trim_end_matches('/').to_owned();
    }
    if let Some(t) = flag_val(&args, "--token") {
        cfg.token = t;
    }
    if has_flag(&args, "-k") || has_flag(&args, "--insecure") {
        cfg.insecure = true;
    }
    cfg.json_out = has_flag(&args, "--json");

    let pos = positional(&args, 1);
    if pos.is_empty() {
        print_help();
        return;
    }
    let cmd = pos[0].as_str();
    let sub = pos.get(1).map(|s| s.as_str()).unwrap_or("");
    let arg2 = pos.get(2).map(|s| s.as_str()).unwrap_or("");

    let mut run = || -> Result<(), String> {
        match (cmd, sub) {
            ("root-info", _) => {
                let env_path = "/etc/nr/nr.env";
                let raw = fs::read_to_string(env_path)
                    .map_err(|e| format!("cannot read {env_path} (try sudo): {e}"))?;
                for line in raw.lines() {
                    if line.starts_with("NR_ROOT_EMAIL=") || line.starts_with("NR_ROOT_PASSWORD=") {
                        println!("{line}");
                    }
                }
                println!("Note: if changed inside web panel, use: sudo /opt/nr/bin/nr-server --data-dir /var/lib/nr --reset-root-password '<NewPass>'");
            }
            ("login", _) => {
                let email = flag_val(&args, "--email").ok_or("--email is required")?;
                let pass = flag_val(&args, "--password").ok_or("--password is required")?;
                let mut body = Json::obj();
                body.set("identifier", Json::from(email));
                body.set("password", Json::from(pass));
                body.set("device_fingerprint", Json::from("nr-cli"));
                if let Some(totp) = flag_val(&args, "--totp") {
                    body.set("totp_code", Json::from(totp));
                }
                let (st, j) = api_call(&cfg, "POST", "/api/v1/auth/login", Some(&body.to_json_string()), false)?;
                if st == 200 {
                    if let Some(tok) = j.get_str("access_token") {
                        cfg.token = tok.to_owned();
                        save_config(&cfg);
                        println!("Logged in successfully. Session saved to {}", cfg.path.display());
                        if let Some(role) = j.get("account").and_then(|a| a.get_str("role")) {
                            println!("Role: {role}");
                        }
                        return Ok(());
                    }
                }
                print_result(&cfg, st, &j);
            }
            ("logout", _) => {
                let _ = api_call(&cfg, "POST", "/api/v1/auth/logout", Some("{}"), true);
                cfg.token.clear();
                save_config(&cfg);
                println!("Logged out.");
            }
            ("stats", _) => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/stats/overview", None, true)?;
                print_result(&cfg, st, &j);
            }
            ("me", "") => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/me", None, true)?;
                print_result(&cfg, st, &j);
            }
            ("me", "update") => {
                let mut b = Json::obj();
                if let Some(v) = flag_val(&args, "--full-name").or_else(|| flag_val(&args, "--name")) {
                    b.set("full_name", Json::from(v));
                }
                if let Some(v) = flag_val(&args, "--phone") {
                    b.set("phone", Json::from(v));
                }
                if let Some(v) = flag_val(&args, "--telegram") {
                    b.set("telegram", Json::from(v));
                }
                let (st, j) = api_call(&cfg, "PATCH", "/api/v1/me", Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("me", "password") => {
                let mut b = Json::obj();
                b.set("current_password", Json::from(flag_val(&args, "--old").ok_or("--old required")?));
                b.set("new_password", Json::from(flag_val(&args, "--new").ok_or("--new required")?));
                let (st, j) = api_call(&cfg, "POST", "/api/v1/me/change-password", Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("me", "totp-setup") => {
                let (st, j) = api_call(&cfg, "POST", "/api/v1/me/totp/setup", Some("{}"), true)?;
                print_result(&cfg, st, &j);
            }
            ("me", "totp-enable") => {
                let mut b = Json::obj();
                b.set("code", Json::from(flag_val(&args, "--code").ok_or("--code required")?));
                let (st, j) = api_call(&cfg, "POST", "/api/v1/me/totp/enable", Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("me", "sessions") => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/me/sessions", None, true)?;
                print_result(&cfg, st, &j);
            }

            // Resellers
            ("resellers", "list") | ("resellers", "") => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/resellers", None, true)?;
                if st >= 400 || cfg.json_out {
                    print_result(&cfg, st, &j);
                } else {
                    print_table(
                        j.get("items").and_then(Json::as_array).unwrap_or(&[]),
                        &[("ID", "id"), ("NAME", "display_name"), ("EMAIL", "email"), ("ACTIVE", "is_active"), ("ADMINS", "used_admins"), ("MAX_LIVE", "max_live_users"), ("MAX_SESS", "max_concurrent_sessions")],
                    );
                }
            }
            ("resellers", "get") => {
                if arg2.is_empty() { return Err("reseller id required".to_owned()); }
                let (st, j) = api_call(&cfg, "GET", &format!("/api/v1/resellers/{arg2}"), None, true)?;
                print_result(&cfg, st, &j);
            }
            ("resellers", "create") => {
                let mut b = Json::obj();
                b.set("display_name", Json::from(flag_val(&args, "--name").ok_or("--name required")?));
                b.set("email", Json::from(flag_val(&args, "--email").ok_or("--email required")?));
                b.set("password", Json::from(flag_val(&args, "--password").ok_or("--password required")?));
                if let Some(v) = flag_val(&args, "--max-admins").and_then(|x| x.parse::<u32>().ok()) { b.set("max_admins", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--max-live").and_then(|x| x.parse::<u32>().ok()) { b.set("max_live_users", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--max-sessions").and_then(|x| x.parse::<u32>().ok()) { b.set("max_concurrent_sessions", Json::from(v)); }
                let (st, j) = api_call(&cfg, "POST", "/api/v1/resellers", Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("resellers", "update") => {
                if arg2.is_empty() { return Err("reseller id required".to_owned()); }
                let mut b = Json::obj();
                if let Some(v) = flag_val(&args, "--name") { b.set("display_name", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--email") { b.set("email", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--password") { b.set("password", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--max-admins").and_then(|x| x.parse::<u32>().ok()) { b.set("max_admins", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--max-live").and_then(|x| x.parse::<u32>().ok()) { b.set("max_live_users", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--max-sessions").and_then(|x| x.parse::<u32>().ok()) { b.set("max_concurrent_sessions", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--active") { b.set("is_active", Json::from(v == "true" || v == "1")); }
                let (st, j) = api_call(&cfg, "PATCH", &format!("/api/v1/resellers/{arg2}"), Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("resellers", "delete") => {
                if arg2.is_empty() { return Err("reseller id required".to_owned()); }
                let q = if has_flag(&args, "--force") { "?force=1" } else { "" };
                let (st, j) = api_call(&cfg, "DELETE", &format!("/api/v1/resellers/{arg2}{q}"), None, true)?;
                print_result(&cfg, st, &j);
            }
            ("resellers", "rotate-code") => {
                if arg2.is_empty() { return Err("reseller id required".to_owned()); }
                let (st, j) = api_call(&cfg, "POST", &format!("/api/v1/resellers/{arg2}/rotate-code"), Some("{}"), true)?;
                print_result(&cfg, st, &j);
            }

            // Admins
            ("admins", "list") | ("admins", "") => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/admins", None, true)?;
                if st >= 400 || cfg.json_out {
                    print_result(&cfg, st, &j);
                } else {
                    print_table(
                        j.get("items").and_then(Json::as_array).unwrap_or(&[]),
                        &[("ID", "id"), ("NAME", "display_name"), ("EMAIL", "email"), ("RESELLER", "reseller_id"), ("ACTIVE", "is_active"), ("MAX_LIVE", "max_live_users"), ("MAX_SESS", "max_concurrent_sessions")],
                    );
                }
            }
            ("admins", "get") => {
                if arg2.is_empty() { return Err("admin id required".to_owned()); }
                let (st, j) = api_call(&cfg, "GET", &format!("/api/v1/admins/{arg2}"), None, true)?;
                print_result(&cfg, st, &j);
            }
            ("admins", "create") => {
                let mut b = Json::obj();
                b.set("reseller", Json::from(flag_val(&args, "--reseller").unwrap_or_else(|| "root".to_owned())));
                b.set("display_name", Json::from(flag_val(&args, "--name").ok_or("--name required")?));
                b.set("email", Json::from(flag_val(&args, "--email").ok_or("--email required")?));
                b.set("password", Json::from(flag_val(&args, "--password").ok_or("--password required")?));
                if let Some(v) = flag_val(&args, "--max-live").and_then(|x| x.parse::<u32>().ok()) { b.set("max_live_users", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--max-sessions").and_then(|x| x.parse::<u32>().ok()) { b.set("max_concurrent_sessions", Json::from(v)); }
                let (st, j) = api_call(&cfg, "POST", "/api/v1/admins", Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("admins", "update") => {
                if arg2.is_empty() { return Err("admin id required".to_owned()); }
                let mut b = Json::obj();
                if let Some(v) = flag_val(&args, "--name") { b.set("display_name", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--email") { b.set("email", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--password") { b.set("password", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--reseller") { b.set("reseller", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--max-live").and_then(|x| x.parse::<u32>().ok()) { b.set("max_live_users", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--max-sessions").and_then(|x| x.parse::<u32>().ok()) { b.set("max_concurrent_sessions", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--active") { b.set("is_active", Json::from(v == "true" || v == "1")); }
                let (st, j) = api_call(&cfg, "PATCH", &format!("/api/v1/admins/{arg2}"), Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("admins", "delete") => {
                if arg2.is_empty() { return Err("admin id required".to_owned()); }
                let (st, j) = api_call(&cfg, "DELETE", &format!("/api/v1/admins/{arg2}"), None, true)?;
                print_result(&cfg, st, &j);
            }
            ("admins", "rotate-code") => {
                if arg2.is_empty() { return Err("admin id required".to_owned()); }
                let (st, j) = api_call(&cfg, "POST", &format!("/api/v1/admins/{arg2}/rotate-code"), Some("{}"), true)?;
                print_result(&cfg, st, &j);
            }

            // Users
            ("users", "list") | ("users", "") => {
                let q = flag_val(&args, "--presence").map(|p| format!("?presence={p}")).unwrap_or_default();
                let (st, j) = api_call(&cfg, "GET", &format!("/api/v1/users{q}"), None, true)?;
                if st >= 400 || cfg.json_out {
                    print_result(&cfg, st, &j);
                } else {
                    print_table(
                        j.get("items").and_then(Json::as_array).unwrap_or(&[]),
                        &[("ID", "id"), ("PUBLIC_ID", "public_id"), ("NAME", "full_name"), ("EMAIL", "email"), ("PRESENCE", "presence"), ("ADMIN", "admin_id")],
                    );
                }
            }
            ("users", "get") => {
                if arg2.is_empty() { return Err("user id required".to_owned()); }
                let (st, j) = api_call(&cfg, "GET", &format!("/api/v1/users/{arg2}"), None, true)?;
                print_result(&cfg, st, &j);
            }
            ("users", "create") => {
                let mut b = Json::obj();
                b.set("admin", Json::from(flag_val(&args, "--admin").unwrap_or_else(|| "root".to_owned())));
                b.set("full_name", Json::from(flag_val(&args, "--name").ok_or("--name required")?));
                b.set("email", Json::from(flag_val(&args, "--email").ok_or("--email required")?));
                b.set("password", Json::from(flag_val(&args, "--password").ok_or("--password required")?));
                let (st, j) = api_call(&cfg, "POST", "/api/v1/users", Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("users", "update") => {
                if arg2.is_empty() { return Err("user id required".to_owned()); }
                let mut b = Json::obj();
                if let Some(v) = flag_val(&args, "--name") { b.set("full_name", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--email") { b.set("email", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--password") { b.set("password", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--admin") { b.set("admin", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--active") { b.set("is_active", Json::from(v == "true" || v == "1")); }
                let (st, j) = api_call(&cfg, "PATCH", &format!("/api/v1/users/{arg2}"), Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("users", "delete") => {
                if arg2.is_empty() { return Err("user id required".to_owned()); }
                let (st, j) = api_call(&cfg, "DELETE", &format!("/api/v1/users/{arg2}"), None, true)?;
                print_result(&cfg, st, &j);
            }

            // Devices / Sessions / Relays
            ("devices", _) => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/devices", None, true)?;
                print_result(&cfg, st, &j);
            }
            ("sessions", "list") | ("sessions", "") => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/sessions", None, true)?;
                if st >= 400 || cfg.json_out {
                    print_result(&cfg, st, &j);
                } else {
                    print_table(
                        j.get("items").and_then(Json::as_array).unwrap_or(&[]),
                        &[("ID", "id"), ("TARGET", "supportee_public_id"), ("MODE", "transport_mode"), ("RESULT", "result"), ("RELAY", "relay_id")],
                    );
                }
            }
            ("sessions", "terminate") => {
                if arg2.is_empty() { return Err("session id required".to_owned()); }
                let (st, j) = api_call(&cfg, "POST", &format!("/api/v1/sessions/{arg2}/terminate"), Some("{}"), true)?;
                print_result(&cfg, st, &j);
            }
            ("relays", _) => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/infra/relays", None, true)?;
                print_result(&cfg, st, &j);
            }

            // Security: Bans & Audit
            ("bans", "list") | ("bans", "") => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/security/bans", None, true)?;
                if st >= 400 || cfg.json_out {
                    print_result(&cfg, st, &j);
                } else {
                    print_table(
                        j.get("items").and_then(Json::as_array).unwrap_or(&[]),
                        &[("ID", "id"), ("IP", "ip"), ("IDENTIFIER", "identifier"), ("ATTEMPTS", "failed_attempts"), ("PERMANENT", "is_permanent"), ("LOCKED_UNTIL", "locked_until")],
                    );
                }
            }
            ("bans", "unban") => {
                if arg2.is_empty() { return Err("target (ip, email, id, or all) required".to_owned()); }
                let mut b = Json::obj();
                if arg2 == "all" {
                    b.set("all", Json::from(true));
                } else {
                    b.set("target", Json::from(arg2));
                }
                let (st, j) = api_call(&cfg, "POST", "/api/v1/security/bans/unban", Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }
            ("audit", _) => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/audit-logs", None, true)?;
                if st >= 400 || cfg.json_out {
                    print_result(&cfg, st, &j);
                } else {
                    print_table(
                        j.get("items").and_then(Json::as_array).unwrap_or(&[]),
                        &[("TIME", "occurred_at"), ("ROLE", "actor_role"), ("ACTION", "action"), ("TARGET", "target"), ("IP", "ip")],
                    );
                }
            }

            // Settings
            ("settings", "get") | ("settings", "") => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/settings", None, true)?;
                print_result(&cfg, st, &j);
            }
            ("settings", "set") => {
                let mut b = Json::obj();
                if let Some(v) = flag_val(&args, "--min-version") { b.set("min_supported_version_windows", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--lockout-attempts").and_then(|x| x.parse::<u32>().ok()) { b.set("lockout_max_attempts", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--lockout-seconds").and_then(|x| x.parse::<u64>().ok()) { b.set("lockout_duration_seconds", Json::from(v)); }
                if let Some(v) = flag_val(&args, "--max-file-bytes").and_then(|x| x.parse::<u64>().ok()) { b.set("max_file_size_bytes", Json::from(v)); }
                let (st, j) = api_call(&cfg, "PUT", "/api/v1/settings", Some(&b.to_json_string()), true)?;
                print_result(&cfg, st, &j);
            }

            // Updates & Releases
            ("updates", "check") => {
                let (st, j) = api_call(&cfg, "POST", "/api/v1/updates/server/check", Some("{}"), true)?;
                print_result(&cfg, st, &j);
            }
            ("updates", "apply") => {
                let (st, j) = api_call(&cfg, "POST", "/api/v1/updates/server/apply", Some("{}"), true)?;
                print_result(&cfg, st, &j);
            }
            ("updates", "status") => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/updates/server/status", None, true)?;
                print_result(&cfg, st, &j);
            }
            ("updates", "releases") => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/updates/releases", None, true)?;
                print_result(&cfg, st, &j);
            }
            ("updates", "fetch-clients") => {
                let (st, j) = api_call(&cfg, "POST", "/api/v1/updates/fetch-github-clients", Some("{}"), true)?;
                print_result(&cfg, st, &j);
            }
            ("updates", "upload") => {
                let file = flag_val(&args, "--file").ok_or("--file required")?;
                let fname = flag_val(&args, "--filename").unwrap_or_else(|| {
                    std::path::Path::new(&file)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "upload.exe".to_owned())
                });
                let (st, j) = api_upload_file(&cfg, &fname, &file)?;
                print_result(&cfg, st, &j);
            }
            ("downloads", _) => {
                let (st, j) = api_call(&cfg, "GET", "/api/v1/downloads/apps", None, true)?;
                print_result(&cfg, st, &j);
            }
            _ => {
                print_help();
                return Err(format!("unknown command: {cmd} {sub}"));
            }
        }
        Ok(())
    };

    if let Err(e) = run() {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}
