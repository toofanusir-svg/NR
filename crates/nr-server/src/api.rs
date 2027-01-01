//! Complete REST API router for NR Central Server.

use crate::store::Store;
use nr_core::http::{HttpRequest, HttpResponse};
use nr_core::{is_version_older, now_unix_secs};
use nr_crypto::encoding::hex_encode;
use nr_crypto::limits::{AUTH_LOCKOUT_SECONDS, AUTH_MAX_FAILED_ATTEMPTS};
use nr_crypto::password::{dummy_verify, hash_secret, verify_secret};
use nr_crypto::rand::{random_bytes, random_uuid_v4};
use nr_crypto::sha256::sha256_hex;
use nr_crypto::totp::{generate_secret_base32, otpauth_uri, verify_totp};
use nr_proto::json::{self, Json};
use nr_proto::sign_ticket;
use std::fs;
use std::sync::{Arc, Mutex};

const NON_LEAKING_LOGIN_MSG: &str = "اطلاعات ورود نامعتبر است یا در حال حاضر امکان ورود وجود ندارد.";

pub type SharedStore = Arc<Mutex<Store>>;

pub fn handle_request(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    if req.method == "OPTIONS" {
        return HttpResponse::no_content();
    }

    let path = req.path.as_str();
    let method = req.method.as_str();

    // Embedded Persian RTL Web Admin Panel
    if method == "GET" && (path == "/" || path == "/panel" || path == "/index.html") {
        return HttpResponse::html(crate::ui::ADMIN_PANEL_HTML);
    }

    // Public health endpoint (used by installers & server auto-update rollback probe)
    if method == "GET" && path == "/api/v1/health" {
        let s = store.lock().unwrap();
        let mut out = Json::obj();
        out.set("status", Json::from("ok"));
        out.set("service", Json::from("nr-server"));
        out.set("version", Json::from(env!("CARGO_PKG_VERSION")));
        out.set("commit", Json::from(current_build_commit(&s)));
        out.set("protocol_version", Json::from(nr_proto::PROTOCOL_VERSION as u32));
        out.set("time", Json::from(now_unix_secs()));
        return HttpResponse::json(200, &out);
    }

    // Public client/server update check
    if method == "GET" && path == "/api/v1/updates/check" {
        return handle_update_check(store, req);
    }
    if method == "GET" && path.starts_with("/api/v1/updates/download/") {
        let name = path.trim_start_matches("/api/v1/updates/download/");
        return handle_update_download(store, name);
    }
    if method == "GET" && path == "/api/v1/downloads/apps" {
        return handle_list_app_downloads(store, req);
    }
    if method == "GET" && path == "/api/v1/downloads/client/user" {
        return handle_download_client_app(store, "user");
    }

    // Public device ID claim, guest heartbeat & live session signaling/streaming
    match (method, path) {
        ("POST", "/api/v1/devices/claim-id") => return handle_claim_device_id(store, req),
        ("POST", "/api/v1/devices/guest-heartbeat") => return handle_guest_heartbeat(store, req),
        ("POST", "/api/v1/sessions/guest-request") => return handle_guest_session_request(store, req),
        ("POST", "/api/v1/sessions/respond") => return handle_session_respond(store, req),
        ("GET", "/api/v1/sessions/status") => return handle_session_status(store, req),
        ("POST", "/api/v1/sessions/end") => return handle_session_end(store, req),
        ("POST", "/api/v1/sessions/quality") => return handle_session_quality(store, req),
        ("POST", "/api/v1/sessions/protocol") => return handle_session_protocol(store, req),
        ("POST", "/api/v1/sessions/frame") => return handle_session_frame_upload(store, req),
        ("GET", "/api/v1/sessions/frame") => return handle_session_frame_download(store, req),
        ("POST", "/api/v1/sessions/input") => return handle_session_input_push(store, req),
        ("GET", "/api/v1/sessions/input") => return handle_session_input_pop(store, req),
        ("POST", "/api/v1/sessions/p2p/signal") => return handle_session_p2p_signal_post(store, req),
        ("GET", "/api/v1/sessions/p2p/signal") => return handle_session_p2p_signal_get(store, req),
        ("POST", "/api/v1/sessions/tunnel") => return handle_session_tunnel_push(store, req),
        ("GET", "/api/v1/sessions/tunnel") => return handle_session_tunnel_pop(store, req),
        _ => {}
    }

    // Auth endpoints
    match (method, path) {
        ("POST", "/api/v1/auth/register") => return handle_register(store, req),
        ("POST", "/api/v1/auth/verify-email") => return handle_verify_email(store, req),
        ("POST", "/api/v1/auth/login") => return handle_login(store, req),
        ("POST", "/api/v1/auth/refresh") => return handle_refresh(store, req),
        ("POST", "/api/v1/auth/recovery/request") => return handle_recovery_request(store, req),
        _ => {}
    }

    // Relay internal heartbeat (authenticated via ticket secret HMAC header)
    if method == "POST" && path == "/api/v1/infra/relays/heartbeat" {
        return handle_relay_heartbeat(store, req);
    }

    // Everything below requires valid Bearer access token
    let token = match req.bearer_token() {
        Some(t) => t,
        None => return HttpResponse::error(401, "AUTH_REQUIRED", "نیاز به احراز هویت است."),
    };
    let (account_id, role) = {
        let guard = store.lock().unwrap();
        match guard.verify_access_token(token) {
            Some(pair) => pair,
            None => return HttpResponse::error(401, "AUTH_INVALID_TOKEN", "توکن نامعتبر یا منقضی است."),
        }
    };

    match (method, path) {
        ("POST", "/api/v1/auth/logout") => handle_logout(store, req, &account_id, &role),
        ("GET", "/api/v1/me") => handle_me_get(store, &account_id),
        ("PATCH", "/api/v1/me") => handle_me_patch(store, req, &account_id, &role),
        ("POST", "/api/v1/me/change-password") => handle_change_password(store, req, &account_id, &role),
        ("POST", "/api/v1/me/totp/setup") => handle_totp_setup(store, &account_id),
        ("POST", "/api/v1/me/totp/enable") => handle_totp_enable(store, req, &account_id),
        ("GET", "/api/v1/me/sessions") => handle_my_sessions(store, &account_id),
        ("DELETE", "/api/v1/me/sessions") => handle_revoke_other_sessions(store, req, &account_id),

        ("GET", "/api/v1/stats/overview") => handle_stats_overview(store, &account_id, &role),

        ("GET", "/api/v1/resellers") => handle_list_resellers(store, &role),
        ("POST", "/api/v1/resellers") => handle_create_reseller(store, req, &account_id, &role),
        ("GET", p) if p.starts_with("/api/v1/resellers/") => {
            let id = p.trim_start_matches("/api/v1/resellers/");
            handle_get_reseller(store, id, &role)
        }
        ("PATCH", p) if p.starts_with("/api/v1/resellers/") => {
            let id = p.trim_start_matches("/api/v1/resellers/");
            handle_patch_reseller(store, req, id, &account_id, &role)
        }
        ("DELETE", p) if p.starts_with("/api/v1/resellers/") => {
            let id = p.trim_start_matches("/api/v1/resellers/");
            handle_delete_reseller(store, req, id, &account_id, &role)
        }
        ("POST", p) if p.starts_with("/api/v1/resellers/") && p.ends_with("/rotate-code") => {
            let id = p
                .trim_start_matches("/api/v1/resellers/")
                .trim_end_matches("/rotate-code");
            handle_rotate_code(store, "reseller", id, &account_id, &role, &req.remote_ip)
        }

        ("GET", "/api/v1/admins") => handle_list_admins(store, &account_id, &role),
        ("POST", "/api/v1/admins") => handle_create_admin(store, req, &account_id, &role),
        ("GET", p) if p.starts_with("/api/v1/admins/") => {
            let id = p.trim_start_matches("/api/v1/admins/");
            handle_get_admin(store, id, &account_id, &role)
        }
        ("PATCH", p) if p.starts_with("/api/v1/admins/") => {
            let id = p.trim_start_matches("/api/v1/admins/");
            handle_patch_admin(store, req, id, &account_id, &role)
        }
        ("DELETE", p) if p.starts_with("/api/v1/admins/") => {
            let id = p.trim_start_matches("/api/v1/admins/");
            handle_delete_admin(store, id, &account_id, &role, &req.remote_ip)
        }
        ("POST", p) if p.starts_with("/api/v1/admins/") && p.ends_with("/rotate-code") => {
            let id = p
                .trim_start_matches("/api/v1/admins/")
                .trim_end_matches("/rotate-code");
            handle_rotate_code(store, "admin", id, &account_id, &role, &req.remote_ip)
        }

        ("GET", "/api/v1/users") => handle_list_users(store, req, &account_id, &role),
        ("POST", "/api/v1/users") => handle_create_user(store, req, &account_id, &role),
        ("GET", p) if p.starts_with("/api/v1/users/") => {
            let id = p.trim_start_matches("/api/v1/users/");
            handle_get_user(store, id, &account_id, &role)
        }
        ("PATCH", p) if p.starts_with("/api/v1/users/") => {
            let id = p.trim_start_matches("/api/v1/users/");
            handle_patch_user(store, req, id, &account_id, &role)
        }
        ("DELETE", p) if p.starts_with("/api/v1/users/") => {
            let id = p.trim_start_matches("/api/v1/users/");
            handle_delete_user(store, id, &account_id, &role, &req.remote_ip)
        }

        ("GET", "/api/v1/devices") => handle_list_devices(store, &account_id, &role),
        ("POST", "/api/v1/devices") => handle_register_device(store, req, &account_id, &role),
        ("POST", "/api/v1/devices/user-heartbeat") => handle_user_heartbeat(store, req, &account_id),
        ("PUT", p) if p.starts_with("/api/v1/devices/") && p.ends_with("/unattended") => {
            let id = p
                .trim_start_matches("/api/v1/devices/")
                .trim_end_matches("/unattended");
            handle_set_unattended(store, req, id, &account_id, true)
        }
        ("DELETE", p) if p.starts_with("/api/v1/devices/") && p.ends_with("/unattended") => {
            let id = p
                .trim_start_matches("/api/v1/devices/")
                .trim_end_matches("/unattended");
            handle_set_unattended(store, req, id, &account_id, false)
        }

        ("GET", "/api/v1/sessions") => handle_list_sessions(store, &account_id, &role),
        ("POST", "/api/v1/sessions/request") => handle_request_remote_session(store, req, &account_id, &role),
        ("POST", p) if p.starts_with("/api/v1/sessions/") && p.ends_with("/terminate") => {
            let id = p
                .trim_start_matches("/api/v1/sessions/")
                .trim_end_matches("/terminate");
            handle_terminate_session(store, id, &account_id, &role, &req.remote_ip)
        }

        ("GET", "/api/v1/infra/relays") => handle_list_relays(store, &role),
        ("GET", "/api/v1/audit-logs") => handle_list_audit_logs(store, &role),
        ("GET", "/api/v1/security/bans") => handle_list_bans(store, &role),
        ("POST", "/api/v1/security/bans/unban") => handle_unban(store, req, &account_id, &role),
        ("GET", "/api/v1/settings") => handle_get_settings(store, &role),
        ("PUT", "/api/v1/settings") => handle_put_settings(store, req, &account_id, &role),

        ("GET", "/api/v1/downloads/client/admin") => {
            if !matches!(role.as_str(), "root_admin" | "reseller" | "admin") {
                HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی دانلود اپ مدیر فقط برای مدیران و ریسلرها مجاز است.")
            } else {
                handle_download_client_app(store, "admin")
            }
        }
        ("GET", "/api/v1/updates/releases") => handle_list_releases(store, &role),
        ("POST", "/api/v1/updates/releases") => handle_publish_release(store, req, &account_id, &role),
        ("POST", "/api/v1/updates/upload") => handle_upload_release_file(store, req, &account_id, &role),
        ("POST", "/api/v1/updates/fetch-github-clients") => handle_fetch_github_clients(store, req, &account_id, &role),
        ("POST", "/api/v1/updates/server/check") => handle_server_update_check(store, &role),
        ("POST", "/api/v1/updates/server/apply") => handle_server_update_apply(store, req, &account_id, &role),
        ("GET", "/api/v1/updates/server/status") => handle_server_update_status(store, &role),

        _ => HttpResponse::error(404, "NOT_FOUND", "مسیر درخواستی یافت نشد."),
    }
}

fn parse_body(req: &HttpRequest) -> Result<Json, HttpResponse> {
    json::parse(req.body_str())
        .map_err(|_| HttpResponse::error(400, "INVALID_JSON", "ساختار JSON نامعتبر است."))
}

fn handle_register(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let full_name = body.get_str("full_name").unwrap_or("").trim();
    let email = body.get_str("email").unwrap_or("").trim().to_lowercase();
    let password = body.get_str("password").unwrap_or("");
    let admin_code = body.get_str("admin_security_code").unwrap_or("").trim();

    if full_name.is_empty() || !email.contains('@') || password.len() < 10 {
        return HttpResponse::error(400, "VALIDATION_ERROR", "فیلدهای ثبت‌نام ناقص یا نامعتبر هستند (رمز حداقل ۱۰ کاراکتر).");
    }

    let mut s = store.lock().unwrap();
    if s.is_email_taken(&email) {
        return HttpResponse::error(409, "EMAIL_EXISTS", "این ایمیل قبلاً در سامانه ثبت شده است.");
    }
    let (admin_id, reseller_id) = if admin_code.is_empty() {
        ("root".to_owned(), "root".to_owned())
    } else {
        let aid = match s.find_security_code_owner("admin", admin_code) {
            Some(id) => id,
            None => return HttpResponse::error(403, "INVALID_ADMIN_CODE", "کد امنیتی مدیر نامعتبر است."),
        };
        let rid = match s
            .array("admins")
            .iter()
            .find(|a| a.get_str("id") == Some(&aid) && a.get_bool("is_active").unwrap_or(false))
            .and_then(|a| a.get_str("reseller_id"))
            .map(|s| s.to_owned())
        {
            Some(r) => r,
            None => return HttpResponse::error(403, "ADMIN_INACTIVE", "مدیر مربوطه غیرفعال است."),
        };
        (aid, rid)
    };

    let pass_hash = match hash_secret(password) {
        Ok(h) => h,
        Err(_) => return HttpResponse::error(500, "INTERNAL", "خطای داخلی"),
    };
    let now = now_unix_secs();
    let acc_id = random_uuid_v4();
    let mut acc = Json::obj();
    acc.set("id", Json::from(acc_id.clone()));
    acc.set("role", Json::from("user"));
    acc.set("full_name", Json::from(full_name));
    acc.set("email", Json::from(email.clone()));
    acc.set("email_verified", Json::from(false));
    acc.set("phone", Json::from(""));
    acc.set("phone_verified", Json::from(false));
    acc.set("telegram", Json::from(""));
    acc.set("telegram_verified", Json::from(false));
    acc.set("preferred_mfa_channel", Json::from("email"));
    acc.set("password_hash", Json::from(pass_hash));
    acc.set("totp_enabled", Json::from(false));
    acc.set("totp_secret", Json::from(""));
    acc.set("status", Json::from("pending_verification"));
    acc.set("lockout_strikes", Json::from(0u32));
    acc.set("pending_admin_id", Json::from(admin_id));
    acc.set("pending_reseller_id", Json::from(reseller_id));
    acc.set("created_at", Json::from(now));
    s.push("accounts", acc);

    let code_bytes = random_bytes(4).unwrap_or_else(|_| vec![1, 2, 3, 4]);
    let otp = format!("{:06}", u32::from_be_bytes(code_bytes.try_into().unwrap()) % 1_000_000);
    let mut ver = Json::obj();
    ver.set("id", Json::from(random_uuid_v4()));
    ver.set("account_id", Json::from(acc_id));
    ver.set("email", Json::from(email.clone()));
    ver.set("channel", Json::from("email"));
    ver.set("code_hash", Json::from(Store::hash_key(&otp)));
    ver.set("expires_at", Json::from(now + 600));
    ver.set("consumed", Json::from(false));
    s.push("verifications", ver);
    s.audit(None, "user", "auth.register", &email, &req.remote_ip, Json::obj());
    let _ = s.save();

    let mut out = Json::obj();
    out.set("status", Json::from("pending_verification"));
    out.set("message", Json::from("ثبت‌نام انجام شد. کد تأیید ایمیل ارسال گردید."));
    // Exposed only in dev mode when NR_DEV_EXPOSE_OTP=1
    if std::env::var("NR_DEV_EXPOSE_OTP").ok().as_deref() == Some("1") {
        out.set("dev_otp", Json::from(otp));
    }
    HttpResponse::json(201, &out)
}

fn handle_verify_email(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let email = body.get_str("email").unwrap_or("").trim().to_lowercase();
    let code = body.get_str("code").unwrap_or("").trim();
    let now = now_unix_secs();
    let code_hash = Store::hash_key(code);

    let mut s = store.lock().unwrap();
    let mut matched_acc = None;
    for v in s.array_mut("verifications") {
        if v.get_str("email") == Some(&email)
            && !v.get_bool("consumed").unwrap_or(true)
            && v.get_u64("expires_at").unwrap_or(0) >= now
            && v.get_str("code_hash") == Some(&code_hash)
        {
            v.set("consumed", Json::from(true));
            matched_acc = v.get_str("account_id").map(|id| id.to_owned());
            break;
        }
    }
    let acc_id = match matched_acc {
        Some(id) => id,
        None => return HttpResponse::error(400, "INVALID_OTP", "کد تأیید نامعتبر یا منقضی است."),
    };

    let public_id = match s.allocate_public_id() {
        Ok(pid) => pid,
        Err(e) => return HttpResponse::error(500, "ID_ALLOC_FAILED", &e),
    };

    let (admin_id, reseller_id) = match s.find_account_mut(&acc_id) {
        Some(acc) => {
            acc.set("email_verified", Json::from(true));
            acc.set("status", Json::from("active"));
            let a = acc.get_str("pending_admin_id").unwrap_or("").to_owned();
            let r = acc.get_str("pending_reseller_id").unwrap_or("").to_owned();
            (a, r)
        }
        None => return HttpResponse::error(404, "NOT_FOUND", "حساب یافت نشد."),
    };

    let user_id = random_uuid_v4();
    let mut user = Json::obj();
    user.set("id", Json::from(user_id.clone()));
    user.set("account_id", Json::from(acc_id.clone()));
    user.set("public_id", Json::from(public_id.clone()));
    user.set("admin_id", Json::from(admin_id));
    user.set("reseller_id", Json::from(reseller_id));
    user.set("is_active", Json::from(true));
    user.set("last_activity_at", Json::from(now));
    user.set("created_at", Json::from(now));
    s.push("users", user);

    let _ = s.create_security_code("user", &user_id);
    s.audit(Some(&acc_id), "user", "identity.public_id_assigned", &public_id, &req.remote_ip, Json::obj());
    let _ = s.save();

    let mut out = Json::obj();
    out.set("public_id", Json::from(public_id));
    out.set("message", Json::from("ایمیل تأیید شد و شناسه ثابت ۱۲ رقمی صادر گردید."));
    HttpResponse::json(200, &out)
}

fn is_scope_locked(s: &Store, scope_key: &str, now: u64) -> bool {
    s.array("lockouts").iter().any(|l| {
        l.get_str("scope_key") == Some(scope_key)
            && (l.get_bool("is_permanent").unwrap_or(false)
                || l.get_u64("locked_until").unwrap_or(0) > now)
            && !l.get_bool("released").unwrap_or(false)
    })
}

fn client_ip(req: &HttpRequest) -> String {
    if let Some(ip) = req.header("x-real-ip").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return ip.to_owned();
    }
    if let Some(xff) = req.header("x-forwarded-for") {
        if let Some(first) = xff.split(',').next().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return first.to_owned();
        }
    }
    req.remote_ip.clone()
}

fn record_failed_attempt(
    s: &mut Store,
    scope_key: &str,
    account_id: Option<&str>,
    ip: &str,
    identifier: &str,
    now: u64,
) {
    let mut found_idx = None;
    for (i, l) in s.array("lockouts").iter().enumerate() {
        if l.get_str("scope_key") == Some(scope_key)
            && !l.get_bool("released").unwrap_or(false)
            && !l.get_bool("is_permanent").unwrap_or(false)
        {
            found_idx = Some(i);
            break;
        }
    }
    if let Some(i) = found_idx {
        let entry = &mut s.array_mut("lockouts")[i];
        let last_ts = entry.get_u64("updated_at").unwrap_or(0);
        let prev_attempts = if now.saturating_sub(last_ts) > AUTH_LOCKOUT_SECONDS {
            0
        } else {
            entry.get_u32("failed_attempts").unwrap_or(0)
        };
        let next = prev_attempts + 1;
        entry.set("failed_attempts", Json::from(next));
        entry.set("ip", Json::from(ip));
        entry.set("identifier", Json::from(identifier));
        entry.set("updated_at", Json::from(now));
        if next >= AUTH_MAX_FAILED_ATTEMPTS {
            let lock_until = now + AUTH_LOCKOUT_SECONDS;
            entry.set("locked_until", Json::from(lock_until));
            if let Some(aid) = account_id {
                if let Some(acc) = s.find_account_mut(aid) {
                    let strikes = acc.get_u32("lockout_strikes").unwrap_or(0) + 1;
                    acc.set("lockout_strikes", Json::from(strikes));
                }
            }
        }
    } else {
        let mut l = Json::obj();
        l.set("id", Json::from(random_uuid_v4()));
        l.set("scope_key", Json::from(scope_key));
        l.set("account_id", Json::from(account_id.unwrap_or("")));
        l.set("ip", Json::from(ip));
        l.set("identifier", Json::from(identifier));
        l.set("failed_attempts", Json::from(1u32));
        l.set("locked_until", Json::from(0u64));
        l.set("is_permanent", Json::from(false));
        l.set("released", Json::from(false));
        l.set("updated_at", Json::from(now));
        s.push("lockouts", l);
    }
}

fn handle_login(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let identifier = body
        .get_str("identifier")
        .or_else(|| body.get_str("email"))
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if identifier.is_empty() {
        return HttpResponse::error(400, "VALIDATION_ERROR", "ایمیل الزامی است.");
    }
    let password = body.get_str("password").unwrap_or("");
    let device_fp = body.get_str("device_fingerprint").unwrap_or("unknown");
    let totp_code = body.get_str("totp_code").unwrap_or("");

    let now = now_unix_secs();
    let ip = client_ip(req);
    let key_ip = format!("acc_ip:{}", Store::hash_key(&format!("{identifier}|{ip}")));
    let key_dev = format!("acc_dev:{}", Store::hash_key(&format!("{identifier}|{device_fp}")));

    let mut s = store.lock().unwrap();
    if is_scope_locked(&s, &key_ip, now) || is_scope_locked(&s, &key_dev, now) {
        dummy_verify();
        s.audit(None, "anonymous", "auth.login_blocked", &identifier, &ip, Json::obj());
        let _ = s.save();
        return HttpResponse::error(401, "AUTH_INVALID_CREDENTIALS", NON_LEAKING_LOGIN_MSG);
    }

    let acc_opt = s.find_account_by_email(&identifier).cloned();
    let acc = match acc_opt {
        Some(a) => a,
        None => {
            dummy_verify();
            record_failed_attempt(&mut s, &key_ip, None, &ip, &identifier, now);
            record_failed_attempt(&mut s, &key_dev, None, &ip, &identifier, now);
            let _ = s.save();
            return HttpResponse::error(401, "AUTH_INVALID_CREDENTIALS", NON_LEAKING_LOGIN_MSG);
        }
    };

    let acc_id = acc.get_str("id").unwrap_or("").to_owned();
    let role = acc.get_str("role").unwrap_or("user").to_owned();
    let status = acc.get_str("status").unwrap_or("disabled");
    let pass_hash = acc.get_str("password_hash").unwrap_or("");

    if status != "active" || !verify_secret(password, pass_hash) {
        record_failed_attempt(&mut s, &key_ip, Some(&acc_id), &ip, &identifier, now);
        record_failed_attempt(&mut s, &key_dev, Some(&acc_id), &ip, &identifier, now);
        s.audit(Some(&acc_id), &role, "auth.login_failed", &acc_id, &ip, Json::obj());
        let _ = s.save();
        return HttpResponse::error(401, "AUTH_INVALID_CREDENTIALS", NON_LEAKING_LOGIN_MSG);
    }

    if acc.get_bool("totp_enabled").unwrap_or(false) {
        let secret = acc.get_str("totp_secret").unwrap_or("");
        if totp_code.is_empty() {
            return HttpResponse::error(401, "AUTH_MFA_REQUIRED", "کد احراز هویت دومرحله‌ای (TOTP) الزامی است.");
        }
        if !verify_totp(secret, totp_code, now) {
            record_failed_attempt(&mut s, &key_ip, Some(&acc_id), &ip, &identifier, now);
            let _ = s.save();
            return HttpResponse::error(401, "AUTH_INVALID_CREDENTIALS", NON_LEAKING_LOGIN_MSG);
        }
    }

    // Clear active temp counters on successful login
    for l in s.array_mut("lockouts") {
        if (l.get_str("scope_key") == Some(&key_ip) || l.get_str("scope_key") == Some(&key_dev))
            && !l.get_bool("is_permanent").unwrap_or(false)
        {
            l.set("released", Json::from(true));
        }
    }
    if let Some(a) = s.find_account_mut(&acc_id) {
        a.set("last_login_at", Json::from(now));
    }

    let mut tokens = match s.issue_tokens(&acc_id, &role, &ip, device_fp) {
        Ok(t) => t,
        Err(_) => return HttpResponse::error(500, "TOKEN_ERROR", "خطا در صدور توکن"),
    };
    let clean_acc = Store::sanitize_account(&acc);
    tokens.set("account", clean_acc);
    if let Some(u) = s.array("users").iter().find(|u| u.get_str("account_id") == Some(&acc_id)).cloned() {
        let uid = u.get_str("id").unwrap_or("").to_owned();
        let dev_uid = body
            .get_str("device_uid")
            .map(|x| x.trim())
            .filter(|x| !x.is_empty())
            .map(|x| x.to_owned())
            .unwrap_or_else(|| format!("user-{uid}"));
        let dev_token = body.get_str("device_token").unwrap_or("").trim();
        let adopted_pid = maybe_adopt_guest_id(&mut s, &uid, &dev_uid, dev_token);
        let pid = adopted_pid.unwrap_or_else(|| u.get_str("public_id").unwrap_or("").to_owned());
        tokens.set("public_id", Json::from(pid));
        let dev_ip = effective_device_ip(req, body.get_str("lan_ip"));
        let hostname = body.get_str("hostname").unwrap_or("Windows PC").trim().to_owned();
        upsert_user_device(&mut s, &uid, &dev_uid, &hostname, &dev_ip, now);
    }
    s.audit(Some(&acc_id), &role, "auth.login_ok", &acc_id, &ip, Json::obj());
    let _ = s.save();
    HttpResponse::json(200, &tokens)
}

fn handle_refresh(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let refresh_plain = body.get_str("refresh_token").unwrap_or("");
    let hash = Store::hash_key(refresh_plain);
    let now = now_unix_secs();

    let mut s = store.lock().unwrap();
    let matched = s
        .array("auth_sessions")
        .iter()
        .find(|x| x.get_str("refresh_hash") == Some(&hash))
        .cloned();
    let sess = match matched {
        Some(x) => x,
        None => return HttpResponse::error(401, "AUTH_INVALID_REFRESH", "نشست نامعتبر است."),
    };
    let family_id = sess.get_str("family_id").unwrap_or("").to_owned();
    let acc_id = sess.get_str("account_id").unwrap_or("").to_owned();
    if sess.get_bool("revoked").unwrap_or(false) {
        // Reuse detection: revoke entire family!
        for x in s.array_mut("auth_sessions") {
            if x.get_str("family_id") == Some(&family_id) {
                x.set("revoked", Json::from(true));
            }
        }
        let _ = s.save();
        return HttpResponse::error(401, "AUTH_REFRESH_REUSED", "نشست به دلایل امنیتی ابطال شد.");
    }
    if sess.get_u64("expires_at").unwrap_or(0) < now {
        return HttpResponse::error(401, "AUTH_REFRESH_EXPIRED", "نشست منقضی شده است.");
    }
    // Rotate old refresh token
    for x in s.array_mut("auth_sessions") {
        if x.get_str("refresh_hash") == Some(&hash) {
            x.set("revoked", Json::from(true));
        }
    }
    let role = s
        .find_account_by_id(&acc_id)
        .and_then(|a| a.get_str("role"))
        .unwrap_or("user")
        .to_owned();
    let tokens = match s.issue_tokens(&acc_id, &role, &req.remote_ip, sess.get_str("device_fp").unwrap_or("")) {
        Ok(t) => t,
        Err(_) => return HttpResponse::error(500, "TOKEN_ERROR", "خطا در چرخش توکن"),
    };
    let _ = s.save();
    HttpResponse::json(200, &tokens)
}

fn handle_recovery_request(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let id = body.get_str("identifier").unwrap_or("").trim().to_lowercase();
    let mut s = store.lock().unwrap();
    s.audit(None, "anonymous", "auth.recovery_requested", &id, &req.remote_ip, Json::obj());
    let _ = s.save();
    let mut out = Json::obj();
    out.set("message", Json::from("اگر حسابی با این مشخصات موجود باشد، دستورالعمل بازیابی ارسال خواهد شد."));
    HttpResponse::json(202, &out)
}

fn handle_logout(store: &SharedStore, req: &HttpRequest, account_id: &str, role: &str) -> HttpResponse {
    let mut s = store.lock().unwrap();
    if let Ok(body) = parse_body(req) {
        if let Some(rt) = body.get_str("refresh_token") {
            let h = Store::hash_key(rt);
            for x in s.array_mut("auth_sessions") {
                if x.get_str("refresh_hash") == Some(&h) && x.get_str("account_id") == Some(account_id) {
                    x.set("revoked", Json::from(true));
                }
            }
        }
    }
    s.audit(Some(account_id), role, "auth.logout", account_id, &req.remote_ip, Json::obj());
    let _ = s.save();
    HttpResponse::no_content()
}

fn handle_me_get(store: &SharedStore, account_id: &str) -> HttpResponse {
    let s = store.lock().unwrap();
    let acc = match s.find_account_by_id(account_id) {
        Some(a) => a,
        None => return HttpResponse::error(404, "NOT_FOUND", "حساب یافت نشد."),
    };
    let mut out = Store::sanitize_account(acc);
    if let Some(u) = s.array("users").iter().find(|u| u.get_str("account_id") == Some(account_id)) {
        out.set("public_id", Json::from(u.get_str("public_id").unwrap_or("")));
    }
    HttpResponse::json(200, &out)
}

fn handle_me_patch(store: &SharedStore, req: &HttpRequest, account_id: &str, role: &str) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let mut s = store.lock().unwrap();
    if let Some(acc) = s.find_account_mut(account_id) {
        if let Some(name) = body.get_str("full_name") {
            acc.set("full_name", Json::from(name.trim()));
        }
        if let Some(ch) = body.get_str("preferred_mfa_channel") {
            if matches!(ch, "email" | "phone" | "telegram" | "totp") {
                acc.set("preferred_mfa_channel", Json::from(ch));
            }
        }
        if let Some(ph) = body.get_str("phone") {
            acc.set("phone", Json::from(ph.trim()));
        }
        if let Some(tg) = body.get_str("telegram") {
            acc.set("telegram", Json::from(tg.trim()));
        }
    }
    s.audit(Some(account_id), role, "profile.updated", account_id, &req.remote_ip, Json::obj());
    let _ = s.save();
    handle_me_get(store, account_id)
}

fn handle_change_password(store: &SharedStore, req: &HttpRequest, account_id: &str, role: &str) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let current = body.get_str("current_password").unwrap_or("");
    let new_pw = body.get_str("new_password").unwrap_or("");
    let totp = body.get_str("totp_code").unwrap_or("");
    if new_pw.len() < 10 {
        return HttpResponse::error(400, "WEAK_PASSWORD", "رمز عبور جدید باید حداقل ۱۰ کاراکتر باشد.");
    }
    let now = now_unix_secs();
    let mut s = store.lock().unwrap();
    let (hash, totp_on, totp_sec) = match s.find_account_by_id(account_id) {
        Some(a) => (
            a.get_str("password_hash").unwrap_or("").to_owned(),
            a.get_bool("totp_enabled").unwrap_or(false),
            a.get_str("totp_secret").unwrap_or("").to_owned(),
        ),
        None => return HttpResponse::error(404, "NOT_FOUND", "حساب یافت نشد."),
    };
    if !verify_secret(current, &hash) {
        return HttpResponse::error(401, "INVALID_PASSWORD", "رمز عبور فعلی اشتباه است.");
    }
    if totp_on && !verify_totp(&totp_sec, totp, now) {
        return HttpResponse::error(401, "INVALID_TOTP", "کد تأیید دومرحله‌ای نامعتبر است.");
    }
    let new_hash = match hash_secret(new_pw) {
        Ok(h) => h,
        Err(_) => return HttpResponse::error(500, "INTERNAL", "خطای داخلی"),
    };
    if let Some(a) = s.find_account_mut(account_id) {
        a.set("password_hash", Json::from(new_hash));
    }
    // Revoke existing sessions on password change
    for x in s.array_mut("auth_sessions") {
        if x.get_str("account_id") == Some(account_id) {
            x.set("revoked", Json::from(true));
        }
    }
    s.audit(Some(account_id), role, "profile.password_changed", account_id, &req.remote_ip, Json::obj());
    let _ = s.save();
    let mut out = Json::obj();
    out.set("message", Json::from("رمز عبور با موفقیت تغییر کرد."));
    HttpResponse::json(200, &out)
}

fn handle_totp_setup(store: &SharedStore, account_id: &str) -> HttpResponse {
    let secret = match generate_secret_base32() {
        Ok(sec) => sec,
        Err(_) => return HttpResponse::error(500, "INTERNAL", "خطای تولید کلید"),
    };
    let mut s = store.lock().unwrap();
    let email = match s.find_account_mut(account_id) {
        Some(a) => {
            a.set("totp_secret", Json::from(secret.clone()));
            a.get_str("email").unwrap_or("user").to_owned()
        }
        None => return HttpResponse::error(404, "NOT_FOUND", "حساب یافت نشد."),
    };
    let _ = s.save();
    let mut out = Json::obj();
    out.set("secret_base32", Json::from(secret.clone()));
    out.set("otpauth_uri", Json::from(otpauth_uri("NR", &email, &secret)));
    HttpResponse::json(200, &out)
}

fn handle_totp_enable(store: &SharedStore, req: &HttpRequest, account_id: &str) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let code = body.get_str("code").unwrap_or("");
    let now = now_unix_secs();
    let mut s = store.lock().unwrap();
    let secret = s
        .find_account_by_id(account_id)
        .and_then(|a| a.get_str("totp_secret"))
        .unwrap_or("")
        .to_owned();
    if secret.is_empty() || !verify_totp(&secret, code, now) {
        return HttpResponse::error(400, "INVALID_TOTP", "کد ۶ رقمی TOTP نامعتبر است.");
    }
    if let Some(a) = s.find_account_mut(account_id) {
        a.set("totp_enabled", Json::from(true));
        a.set("preferred_mfa_channel", Json::from("totp"));
    }
    let _ = s.save();
    let mut out = Json::obj();
    out.set("totp_enabled", Json::from(true));
    HttpResponse::json(200, &out)
}

fn handle_my_sessions(store: &SharedStore, account_id: &str) -> HttpResponse {
    let s = store.lock().unwrap();
    let items: Vec<Json> = s
        .array("auth_sessions")
        .iter()
        .filter(|x| x.get_str("account_id") == Some(account_id) && !x.get_bool("revoked").unwrap_or(false))
        .map(|x| {
            let mut o = Json::obj();
            o.set("id", Json::from(x.get_str("id").unwrap_or("")));
            o.set("ip", Json::from(x.get_str("ip").unwrap_or("")));
            o.set("device_fp", Json::from(x.get_str("device_fp").unwrap_or("")));
            o.set("created_at", Json::from(x.get_u64("created_at").unwrap_or(0)));
            o
        })
        .collect();
    let mut out = Json::obj();
    out.set("items", Json::Array(items));
    HttpResponse::json(200, &out)
}

fn handle_revoke_other_sessions(store: &SharedStore, req: &HttpRequest, account_id: &str) -> HttpResponse {
    let mut s = store.lock().unwrap();
    for x in s.array_mut("auth_sessions") {
        if x.get_str("account_id") == Some(account_id) {
            x.set("revoked", Json::from(true));
        }
    }
    s.audit(Some(account_id), "user", "auth.sessions_revoked_all", account_id, &req.remote_ip, Json::obj());
    let _ = s.save();
    HttpResponse::no_content()
}

fn handle_stats_overview(store: &SharedStore, account_id: &str, role: &str) -> HttpResponse {
    let s = store.lock().unwrap();
    let live_map = s.live_counts_map();
    let mut out = Json::obj();
    out.set("role", Json::from(role));

    match role {
        "root_admin" => {
            let active_sessions = s
                .array("remote_sessions")
                .iter()
                .filter(|r| r.get_str("result") == Some("active"))
                .count();
            out.set("server_version", Json::from(env!("CARGO_PKG_VERSION")));
            out.set("server_commit", Json::from(current_build_commit(&s)));
            out.set("resellers_count", Json::from(s.array("resellers").len()));
            out.set("admins_count", Json::from(s.array("admins").len()));
            out.set("users_count", Json::from(s.array("users").len()));
            out.set("live_users_count", Json::from(live_map.len()));
            out.set("active_sessions_count", Json::from(active_sessions));
            out.set("relays_count", Json::from(s.array("relays").len()));
            out.set("releases_count", Json::from(s.array("releases").len()));
        }
        "reseller" => {
            let res = s
                .array("resellers")
                .iter()
                .find(|r| r.get_str("account_id") == Some(account_id));
            let res_id = res.and_then(|r| r.get_str("id")).unwrap_or("");
            let res_name = res.and_then(|r| r.get_str("display_name")).unwrap_or("");
            let (used_a, alloc_l, alloc_s) = s.reseller_usage(res_id);
            let my_admins_count = s
                .array("admins")
                .iter()
                .filter(|a| a.get_str("reseller_id") == Some(res_id))
                .count();
            let my_users: Vec<&Json> = s
                .array("users")
                .iter()
                .filter(|u| u.get_str("reseller_id") == Some(res_id))
                .collect();
            let my_live = my_users
                .iter()
                .filter(|u| live_map.contains_key(u.get_str("id").unwrap_or("")))
                .count();
            let my_sessions = s
                .array("remote_sessions")
                .iter()
                .filter(|r| {
                    r.get_str("result") == Some("active")
                        && r.get_str("reseller_id") == Some(res_id)
                })
                .count();

            out.set("reseller_name", Json::from(res_name));
            out.set("admins_count", Json::from(my_admins_count));
            out.set("used_admins", Json::from(used_a));
            out.set("max_admins", Json::from(res.and_then(|r| r.get_u32("max_admins")).unwrap_or(0)));
            out.set("users_count", Json::from(my_users.len()));
            out.set("live_users_count", Json::from(my_live));
            out.set("allocated_live", Json::from(alloc_l));
            out.set("max_live_users", Json::from(res.and_then(|r| r.get_u32("max_live_users")).unwrap_or(0)));
            out.set("active_sessions_count", Json::from(my_sessions));
            out.set("allocated_sessions", Json::from(alloc_s));
            out.set(
                "max_concurrent_sessions",
                Json::from(res.and_then(|r| r.get_u32("max_concurrent_sessions")).unwrap_or(0)),
            );
        }
        "admin" => {
            let adm = s
                .array("admins")
                .iter()
                .find(|a| a.get_str("account_id") == Some(account_id));
            let adm_id = adm.and_then(|a| a.get_str("id")).unwrap_or("");
            let adm_name = adm.and_then(|a| a.get_str("display_name")).unwrap_or("");
            let rid = adm.and_then(|a| a.get_str("reseller_id")).unwrap_or("");
            let rname = if rid == "root" {
                "مدیر ارشد (root)".to_owned()
            } else {
                s.array("resellers")
                    .iter()
                    .find(|r| r.get_str("id") == Some(rid))
                    .and_then(|r| r.get_str("display_name"))
                    .unwrap_or(rid)
                    .to_owned()
            };
            let my_users: Vec<&Json> = s
                .array("users")
                .iter()
                .filter(|u| u.get_str("admin_id") == Some(adm_id))
                .collect();
            let my_live = my_users
                .iter()
                .filter(|u| live_map.contains_key(u.get_str("id").unwrap_or("")))
                .count();
            let my_sessions = s
                .array("remote_sessions")
                .iter()
                .filter(|r| {
                    r.get_str("result") == Some("active")
                        && r.get_str("admin_id") == Some(adm_id)
                })
                .count();

            out.set("admin_name", Json::from(adm_name));
            out.set("reseller_name", Json::from(rname));
            out.set("users_count", Json::from(my_users.len()));
            out.set("live_users_count", Json::from(my_live));
            out.set("max_live_users", Json::from(adm.and_then(|a| a.get_u32("max_live_users")).unwrap_or(0)));
            out.set("active_sessions_count", Json::from(my_sessions));
            out.set(
                "max_concurrent_sessions",
                Json::from(adm.and_then(|a| a.get_u32("max_concurrent_sessions")).unwrap_or(0)),
            );
            out.set(
                "allow_file_transfer",
                Json::from(adm.and_then(|a| a.get_bool("allow_file_transfer")).unwrap_or(false)),
            );
            out.set(
                "allow_clipboard",
                Json::from(adm.and_then(|a| a.get_bool("allow_clipboard")).unwrap_or(false)),
            );
        }
        _ => {
            let usr = s
                .array("users")
                .iter()
                .find(|u| u.get_str("account_id") == Some(account_id));
            let uid = usr.and_then(|u| u.get_str("id")).unwrap_or("");
            let pid = usr.and_then(|u| u.get_str("public_id")).unwrap_or("");
            let aid = usr.and_then(|u| u.get_str("admin_id")).unwrap_or("root");
            let aname = if aid == "root" {
                "مدیر ارشد (root)".to_owned()
            } else {
                s.array("admins")
                    .iter()
                    .find(|a| a.get_str("id") == Some(aid))
                    .and_then(|a| a.get_str("display_name"))
                    .unwrap_or(aid)
                    .to_owned()
            };
            out.set("public_id", Json::from(pid));
            out.set("presence", Json::from(if live_map.contains_key(uid) { "live" } else { "offline" }));
            out.set("admin_name", Json::from(aname));
        }
    }
    HttpResponse::json(200, &out)
}

fn handle_list_resellers(store: &SharedStore, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی فقط برای مدیر ارشد مجاز است.");
    }
    let s = store.lock().unwrap();
    let items: Vec<Json> = s
        .array("resellers")
        .iter()
        .map(|r| {
            let mut o = r.clone();
            if let Some(id) = r.get_str("id") {
                let (ua, ul, us) = s.reseller_usage(id);
                o.set("used_admins", Json::from(ua));
                o.set("allocated_live", Json::from(ul));
                o.set("allocated_sessions", Json::from(us));
            }
            o
        })
        .collect();
    let mut out = Json::obj();
    out.set("items", Json::Array(items));
    HttpResponse::json(200, &out)
}

fn handle_create_reseller(store: &SharedStore, req: &HttpRequest, actor_id: &str, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی فقط برای مدیر ارشد مجاز است.");
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let display_name = body.get_str("display_name").unwrap_or("").trim();
    let email = body.get_str("email").unwrap_or("").trim().to_lowercase();
    let password = body.get_str("password").unwrap_or("");
    let max_admins = body.get_u32("max_admins").unwrap_or(5);
    let max_live = body.get_u32("max_live_users").unwrap_or(100);
    let max_sess = body.get_u32("max_concurrent_sessions").unwrap_or(20);

    if display_name.is_empty() || !email.contains('@') || password.len() < 10 {
        return HttpResponse::error(400, "VALIDATION_ERROR", "اطلاعات ریسلر ناقص یا نامعتبر است.");
    }
    if display_name.eq_ignore_ascii_case("root") {
        return HttpResponse::error(400, "RESERVED_NAME", "نام root برای مدیر ارشد رزرو شده است.");
    }
    {
        let s = store.lock().unwrap();
        if s.has_display_name("resellers", display_name, None) {
            return HttpResponse::error(409, "NAME_EXISTS", "ریسلر دیگری با این نام قبلاً ثبت شده است.");
        }
        if s.is_email_taken(&email) {
            return HttpResponse::error(409, "EMAIL_EXISTS", "این ایمیل قبلاً در سامانه ثبت شده است.");
        }
    }
    // Hash password & security code OUTSIDE the global store mutex so concurrent requests stay fast.
    let pass_hash = match hash_secret(password) {
        Ok(h) => h,
        Err(_) => return HttpResponse::error(500, "INTERNAL", "خطای داخلی"),
    };
    let (sec_code, sec_hash) = Store::generate_security_code("reseller").unwrap_or_default();

    let mut s = store.lock().unwrap();
    if s.has_display_name("resellers", display_name, None) {
        return HttpResponse::error(409, "NAME_EXISTS", "ریسلر دیگری با این نام قبلاً ثبت شده است.");
    }
    if s.is_email_taken(&email) {
        return HttpResponse::error(409, "EMAIL_EXISTS", "این ایمیل قبلاً در سامانه ثبت شده است.");
    }
    let now = now_unix_secs();
    let acc_id = random_uuid_v4();
    let mut acc = Json::obj();
    acc.set("id", Json::from(acc_id.clone()));
    acc.set("role", Json::from("reseller"));
    acc.set("full_name", Json::from(display_name));
    acc.set("email", Json::from(email.clone()));
    acc.set("email_verified", Json::from(true));
    acc.set("password_hash", Json::from(pass_hash));
    acc.set("status", Json::from("active"));
    acc.set("totp_enabled", Json::from(false));
    acc.set("created_at", Json::from(now));
    s.push("accounts", acc);

    let res_id = random_uuid_v4();
    let mut res = Json::obj();
    res.set("id", Json::from(res_id.clone()));
    res.set("account_id", Json::from(acc_id));
    res.set("display_name", Json::from(display_name));
    res.set("email", Json::from(email));
    res.set("max_admins", Json::from(max_admins));
    res.set("max_live_users", Json::from(max_live));
    res.set("max_concurrent_sessions", Json::from(max_sess));
    res.set("is_active", Json::from(true));
    res.set("created_at", Json::from(now));
    s.push("resellers", res.clone());

    if !sec_code.is_empty() {
        s.insert_security_code_hashed("reseller", &res_id, &sec_code, sec_hash);
    }
    s.audit(Some(actor_id), role, "reseller.created", &res_id, &req.remote_ip, Json::obj());
    let _ = s.save();

    res.set("security_code_once", Json::from(sec_code));
    HttpResponse::json(201, &res)
}

fn handle_get_reseller(store: &SharedStore, id: &str, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی فقط برای مدیر ارشد مجاز است.");
    }
    let s = store.lock().unwrap();
    let Some(r) = s.array("resellers").iter().find(|r| r.get_str("id") == Some(id)) else {
        return HttpResponse::error(404, "NOT_FOUND", "ریسلر یافت نشد.");
    };
    let mut o = r.clone();
    let (ua, ul, us) = s.reseller_usage(id);
    o.set("used_admins", Json::from(ua));
    o.set("allocated_live", Json::from(ul));
    o.set("allocated_sessions", Json::from(us));
    let users_count = s.array("users").iter().filter(|u| u.get_str("reseller_id") == Some(id)).count();
    o.set("users_count", Json::from(users_count));
    if let Some(acc) = r.get_str("account_id").and_then(|aid| s.find_account_by_id(aid)) {
        o.set("phone", Json::from(acc.get_str("phone").unwrap_or("")));
        o.set("telegram", Json::from(acc.get_str("telegram").unwrap_or("")));
        o.set("last_login_at", Json::from(acc.get_u64("last_login_at").unwrap_or(0)));
    }
    HttpResponse::json(200, &o)
}

fn handle_delete_reseller(
    store: &SharedStore,
    req: &HttpRequest,
    id: &str,
    actor_id: &str,
    role: &str,
) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی فقط برای مدیر ارشد مجاز است.");
    }
    let force = req.query_param("force").map(|v| v == "1" || v == "true").unwrap_or(false);
    let mut s = store.lock().unwrap();
    let child_admins = s.array("admins").iter().filter(|a| a.get_str("reseller_id") == Some(id)).count();
    if child_admins > 0 && !force {
        return HttpResponse::error(
            409,
            "HAS_ADMINS",
            "این ریسلر دارای مدیر زیرمجموعه است. برای حذف و انتقال مدیران به root از force=1 استفاده کنید.",
        );
    }
    let Some(idx) = s.array("resellers").iter().position(|r| r.get_str("id") == Some(id)) else {
        return HttpResponse::error(404, "NOT_FOUND", "ریسلر یافت نشد.");
    };
    let removed = s.array_mut("resellers").remove(idx);
    if let Some(aid) = removed.get_str("account_id") {
        if let Some(a) = s.find_account_mut(aid) {
            a.set("status", Json::from("deleted"));
        }
    }
    for adm in s.array_mut("admins") {
        if adm.get_str("reseller_id") == Some(id) {
            adm.set("reseller_id", Json::from("root"));
        }
    }
    for u in s.array_mut("users") {
        if u.get_str("reseller_id") == Some(id) {
            u.set("reseller_id", Json::from("root"));
        }
    }
    s.audit(Some(actor_id), role, "reseller.deleted", id, &client_ip(req), Json::obj());
    let _ = s.save();
    let mut out = Json::obj();
    out.set("deleted_id", Json::from(id));
    HttpResponse::json(200, &out)
}

fn handle_patch_reseller(store: &SharedStore, req: &HttpRequest, id: &str, actor_id: &str, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی فقط برای مدیر ارشد مجاز است.");
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let mut s = store.lock().unwrap();
    let (used_a, used_l, used_s) = s.reseller_usage(id);
    if let Some(ma) = body.get_u32("max_admins") {
        if ma < used_a {
            return HttpResponse::error(409, "QUOTA_FLOOR_VIOLATION", "سقف مدیران کمتر از تعداد مدیران فعال است.");
        }
    }
    if let Some(ml) = body.get_u32("max_live_users") {
        if ml < used_l {
            return HttpResponse::error(409, "QUOTA_FLOOR_VIOLATION", "سقف کاربران زنده کمتر از سهمیه تخصیص‌یافته است.");
        }
    }
    if let Some(ms) = body.get_u32("max_concurrent_sessions") {
        if ms < used_s {
            return HttpResponse::error(409, "QUOTA_FLOOR_VIOLATION", "سقف نشست هم‌زمان کمتر از سهمیه تخصیص‌یافته است.");
        }
    }
    if let Some(name) = body.get_str("display_name") {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return HttpResponse::error(400, "VALIDATION_ERROR", "نام ریسلر نمی‌تواند خالی باشد.");
        }
        if trimmed.eq_ignore_ascii_case("root") {
            return HttpResponse::error(400, "RESERVED_NAME", "نام root برای مدیر ارشد رزرو شده است.");
        }
        if s.has_display_name("resellers", trimmed, Some(id)) {
            return HttpResponse::error(409, "NAME_EXISTS", "ریسلر دیگری با این نام قبلاً ثبت شده است.");
        }
    }
    let mut updated = None;
    for r in s.array_mut("resellers") {
        if r.get_str("id") == Some(id) {
            if let Some(v) = body.get_str("display_name") {
                r.set("display_name", Json::from(v.trim()));
            }
            if let Some(v) = body.get_u32("max_admins") {
                r.set("max_admins", Json::from(v));
            }
            if let Some(v) = body.get_u32("max_live_users") {
                r.set("max_live_users", Json::from(v));
            }
            if let Some(v) = body.get_u32("max_concurrent_sessions") {
                r.set("max_concurrent_sessions", Json::from(v));
            }
            if let Some(v) = body.get_bool("is_active") {
                r.set("is_active", Json::from(v));
            }
            updated = Some(r.clone());
            break;
        }
    }
    match updated {
        Some(res) => {
            s.audit(Some(actor_id), role, "reseller.updated", id, &req.remote_ip, Json::obj());
            let _ = s.save();
            HttpResponse::json(200, &res)
        }
        None => HttpResponse::error(404, "NOT_FOUND", "ریسلر یافت نشد."),
    }
}

fn handle_rotate_code(store: &SharedStore, scope: &str, owner_id: &str, actor_id: &str, role: &str, ip: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let mut s = store.lock().unwrap();
    let code = match s.create_security_code(scope, owner_id) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error(500, "INTERNAL", &e),
    };
    s.audit(Some(actor_id), role, "security_code.rotated", owner_id, ip, Json::obj());
    let _ = s.save();
    let mut out = Json::obj();
    out.set("scope", Json::from(scope));
    out.set("owner_id", Json::from(owner_id));
    out.set("security_code_once", Json::from(code));
    HttpResponse::json(200, &out)
}

fn handle_list_admins(store: &SharedStore, account_id: &str, role: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let s = store.lock().unwrap();
    let my_reseller_id = s
        .array("resellers")
        .iter()
        .find(|r| r.get_str("account_id") == Some(account_id))
        .and_then(|r| r.get_str("id"))
        .map(|x| x.to_owned());
    let items: Vec<Json> = s
        .array("admins")
        .iter()
        .filter(|a| {
            role == "root_admin" || my_reseller_id.as_deref() == a.get_str("reseller_id")
        })
        .map(|a| {
            let mut o = a.clone();
            let rid = a.get_str("reseller_id").unwrap_or("");
            let rname = if rid == "root" {
                "مدیر ارشد (root)".to_owned()
            } else {
                s.array("resellers")
                    .iter()
                    .find(|r| r.get_str("id") == Some(rid))
                    .and_then(|r| r.get_str("display_name"))
                    .unwrap_or(rid)
                    .to_owned()
            };
            o.set("reseller_name", Json::from(rname));
            o
        })
        .collect();
    let mut out = Json::obj();
    out.set("items", Json::Array(items));
    HttpResponse::json(200, &out)
}

fn handle_create_admin(store: &SharedStore, req: &HttpRequest, actor_id: &str, role: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let s = store.lock().unwrap();
    let (reseller_id, reseller_opt, reseller_name) = if role == "reseller" {
        match s
            .array("resellers")
            .iter()
            .find(|r| r.get_str("account_id") == Some(actor_id))
            .cloned()
        {
            Some(r) => {
                let id = r.get_str("id").unwrap_or("").to_owned();
                let name = r.get_str("display_name").unwrap_or("").to_owned();
                (id, Some(r), name)
            }
            None => return HttpResponse::error(403, "FORBIDDEN_SCOPE", "ریسلر یافت نشد."),
        }
    } else {
        let raw_reseller = body
            .get_str("reseller_id")
            .or_else(|| body.get_str("reseller"))
            .or_else(|| body.get_str("reseller_name"))
            .unwrap_or("");
        match s.resolve_reseller_ref(raw_reseller) {
            Ok(None) => ("root".to_owned(), None, "مدیر ارشد (root)".to_owned()),
            Ok(Some(r)) => {
                let id = r.get_str("id").unwrap_or("").to_owned();
                let name = r.get_str("display_name").unwrap_or("").to_owned();
                (id, Some(r), name)
            }
            Err("empty") => {
                return HttpResponse::error(
                    400,
                    "VALIDATION_ERROR",
                    "نام یا شناسه ریسلر (یا root برای مدیر ارشد) را وارد کنید.",
                )
            }
            Err("ambiguous") => {
                return HttpResponse::error(
                    409,
                    "AMBIGUOUS_RESELLER",
                    "بیش از یک ریسلر با این نام وجود دارد؛ از شناسه یا ایمیل ریسلر استفاده کنید.",
                )
            }
            Err(_) => {
                return HttpResponse::error(
                    404,
                    "RESELLER_NOT_FOUND",
                    "ریسلر مشخص‌شده یافت نشد (نام، ایمیل یا شناسه ریسلر یا root را وارد کنید).",
                )
            }
        }
    };

    let display_name = body.get_str("display_name").unwrap_or("").trim();
    let email = body.get_str("email").unwrap_or("").trim().to_lowercase();
    let password = body.get_str("password").unwrap_or("");
    let max_live = body.get_u32("max_live_users").unwrap_or(10);
    let max_sess = body.get_u32("max_concurrent_sessions").unwrap_or(5);
    if display_name.is_empty() || !email.contains('@') || password.len() < 10 {
        return HttpResponse::error(400, "VALIDATION_ERROR", "اطلاعات مدیر ناقص یا نامعتبر است.");
    }
    if display_name.eq_ignore_ascii_case("root") {
        return HttpResponse::error(400, "RESERVED_NAME", "نام root برای مدیر ارشد رزرو شده است.");
    }
    if s.has_display_name("admins", display_name, None) {
        return HttpResponse::error(409, "NAME_EXISTS", "مدیر دیگری با این نام قبلاً ثبت شده است.");
    }

    if let Some(reseller) = &reseller_opt {
        if !reseller.get_bool("is_active").unwrap_or(false) {
            return HttpResponse::error(403, "RESELLER_INACTIVE", "ریسلر مربوطه غیرفعال است.");
        }
        let (used_a, alloc_l, alloc_s) = s.reseller_usage(&reseller_id);
        if used_a + 1 > reseller.get_u32("max_admins").unwrap_or(0) {
            return HttpResponse::error(409, "QUOTA_ADMIN_LIMIT_REACHED", "سقف مجاز تعداد مدیران ریسلر تکمیل شده است.");
        }
        if alloc_l + max_live > reseller.get_u32("max_live_users").unwrap_or(0) {
            return HttpResponse::error(409, "QUOTA_LIVE_LIMIT_REACHED", "مجموع کاربران زنده مدیران از سقف ریسلر بیشتر است.");
        }
        if alloc_s + max_sess > reseller.get_u32("max_concurrent_sessions").unwrap_or(0) {
            return HttpResponse::error(409, "QUOTA_SESSION_LIMIT_REACHED", "مجموع نشست هم‌زمان مدیران از سقف ریسلر بیشتر است.");
        }
    }
    if s.is_email_taken(&email) {
        return HttpResponse::error(409, "EMAIL_EXISTS", "این ایمیل قبلاً در سامانه ثبت شده است.");
    }
    drop(s);

    // Hash password & security code OUTSIDE the global store mutex so concurrent requests stay fast.
    let pass_hash = match hash_secret(password) {
        Ok(h) => h,
        Err(_) => return HttpResponse::error(500, "INTERNAL", "خطای داخلی"),
    };
    let (sec_code, sec_hash) = Store::generate_security_code("admin").unwrap_or_default();

    let mut s = store.lock().unwrap();
    if s.has_display_name("admins", display_name, None) {
        return HttpResponse::error(409, "NAME_EXISTS", "مدیر دیگری با این نام قبلاً ثبت شده است.");
    }
    if s.is_email_taken(&email) {
        return HttpResponse::error(409, "EMAIL_EXISTS", "این ایمیل قبلاً در سامانه ثبت شده است.");
    }
    let now = now_unix_secs();
    let acc_id = random_uuid_v4();
    let mut acc = Json::obj();
    acc.set("id", Json::from(acc_id.clone()));
    acc.set("role", Json::from("admin"));
    acc.set("full_name", Json::from(display_name));
    acc.set("email", Json::from(email.clone()));
    acc.set("email_verified", Json::from(true));
    acc.set("password_hash", Json::from(pass_hash));
    acc.set("status", Json::from("active"));
    acc.set("totp_enabled", Json::from(false));
    acc.set("created_at", Json::from(now));
    s.push("accounts", acc);

    let admin_id = random_uuid_v4();
    let mut adm = Json::obj();
    adm.set("id", Json::from(admin_id.clone()));
    adm.set("account_id", Json::from(acc_id));
    adm.set("reseller_id", Json::from(reseller_id));
    adm.set("display_name", Json::from(display_name));
    adm.set("email", Json::from(email));
    adm.set("max_live_users", Json::from(max_live));
    adm.set("max_concurrent_sessions", Json::from(max_sess));
    adm.set("allow_file_transfer", Json::from(body.get_bool("allow_file_transfer").unwrap_or(true)));
    adm.set("allow_clipboard", Json::from(body.get_bool("allow_clipboard").unwrap_or(true)));
    adm.set("is_active", Json::from(true));
    adm.set("created_at", Json::from(now));
    s.push("admins", adm.clone());

    if !sec_code.is_empty() {
        s.insert_security_code_hashed("admin", &admin_id, &sec_code, sec_hash);
    }
    s.audit(Some(actor_id), role, "admin.created", &admin_id, &req.remote_ip, Json::obj());
    let _ = s.save();

    adm.set("reseller_name", Json::from(reseller_name));
    adm.set("security_code_once", Json::from(sec_code));
    HttpResponse::json(201, &adm)
}

fn handle_get_admin(store: &SharedStore, id: &str, actor_id: &str, role: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let s = store.lock().unwrap();
    let my_reseller_id = s
        .array("resellers")
        .iter()
        .find(|r| r.get_str("account_id") == Some(actor_id))
        .and_then(|r| r.get_str("id"))
        .map(|x| x.to_owned());
    let Some(a) = s.array("admins").iter().find(|a| a.get_str("id") == Some(id)) else {
        return HttpResponse::error(404, "NOT_FOUND", "مدیر یافت نشد.");
    };
    if role == "reseller" && my_reseller_id.as_deref() != a.get_str("reseller_id") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "این مدیر زیرمجموعه شما نیست.");
    }
    let mut o = a.clone();
    let rid = a.get_str("reseller_id").unwrap_or("");
    let rname = if rid == "root" {
        "مدیر ارشد (root)".to_owned()
    } else {
        s.array("resellers")
            .iter()
            .find(|r| r.get_str("id") == Some(rid))
            .and_then(|r| r.get_str("display_name"))
            .unwrap_or(rid)
            .to_owned()
    };
    let live_map = s.live_counts_map();
    let my_users: Vec<&Json> = s.array("users").iter().filter(|u| u.get_str("admin_id") == Some(id)).collect();
    let my_live = my_users.iter().filter(|u| live_map.contains_key(u.get_str("id").unwrap_or(""))).count();
    o.set("reseller_name", Json::from(rname));
    o.set("users_count", Json::from(my_users.len()));
    o.set("live_users_count", Json::from(my_live));
    if let Some(acc) = a.get_str("account_id").and_then(|aid| s.find_account_by_id(aid)) {
        o.set("phone", Json::from(acc.get_str("phone").unwrap_or("")));
        o.set("telegram", Json::from(acc.get_str("telegram").unwrap_or("")));
        o.set("last_login_at", Json::from(acc.get_u64("last_login_at").unwrap_or(0)));
    }
    HttpResponse::json(200, &o)
}

fn handle_delete_admin(
    store: &SharedStore,
    id: &str,
    actor_id: &str,
    role: &str,
    ip: &str,
) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let mut s = store.lock().unwrap();
    let my_reseller_id = s
        .array("resellers")
        .iter()
        .find(|r| r.get_str("account_id") == Some(actor_id))
        .and_then(|r| r.get_str("id"))
        .map(|x| x.to_owned());
    let Some(idx) = s.array("admins").iter().position(|a| a.get_str("id") == Some(id)) else {
        return HttpResponse::error(404, "NOT_FOUND", "مدیر یافت نشد.");
    };
    if role == "reseller" && my_reseller_id.as_deref() != s.array("admins")[idx].get_str("reseller_id") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "این مدیر زیرمجموعه شما نیست.");
    }
    let removed = s.array_mut("admins").remove(idx);
    if let Some(aid) = removed.get_str("account_id") {
        if let Some(a) = s.find_account_mut(aid) {
            a.set("status", Json::from("deleted"));
        }
    }
    for u in s.array_mut("users") {
        if u.get_str("admin_id") == Some(id) {
            u.set("admin_id", Json::from("root"));
            u.set("reseller_id", Json::from("root"));
        }
    }
    let now = now_unix_secs();
    for sess in s.array_mut("remote_sessions") {
        if sess.get_str("admin_id") == Some(id) && sess.get_str("result") == Some("active") {
            sess.set("result", Json::from("policy_terminated"));
            sess.set("ended_at", Json::from(now));
        }
    }
    s.audit(Some(actor_id), role, "admin.deleted", id, ip, Json::obj());
    let _ = s.save();
    let mut out = Json::obj();
    out.set("deleted_id", Json::from(id));
    HttpResponse::json(200, &out)
}

fn handle_patch_admin(store: &SharedStore, req: &HttpRequest, id: &str, actor_id: &str, role: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let mut s = store.lock().unwrap();
    let my_reseller_id = s
        .array("resellers")
        .iter()
        .find(|r| r.get_str("account_id") == Some(actor_id))
        .and_then(|r| r.get_str("id"))
        .map(|x| x.to_owned());
    let existing_opt = s.array("admins").iter().find(|a| a.get_str("id") == Some(id)).cloned();
    let Some(existing) = existing_opt else {
        return HttpResponse::error(404, "NOT_FOUND", "مدیر یافت نشد.");
    };
    if role == "reseller" && my_reseller_id.as_deref() != existing.get_str("reseller_id") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "این مدیر زیرمجموعه شما نیست.");
    }
    if let Some(name) = body.get_str("display_name") {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return HttpResponse::error(400, "VALIDATION_ERROR", "نام مدیر نمی‌تواند خالی باشد.");
        }
        if trimmed.eq_ignore_ascii_case("root") {
            return HttpResponse::error(400, "RESERVED_NAME", "نام root برای مدیر ارشد رزرو شده است.");
        }
        if s.has_display_name("admins", trimmed, Some(id)) {
            return HttpResponse::error(409, "NAME_EXISTS", "مدیر دیگری با این نام قبلاً ثبت شده است.");
        }
    }
    let new_pass_hash = if let Some(pw) = body.get_str("password").filter(|p| !p.is_empty()) {
        if pw.len() < 10 {
            return HttpResponse::error(400, "WEAK_PASSWORD", "رمز عبور باید حداقل ۱۰ کاراکتر باشد.");
        }
        match hash_secret(pw) {
            Ok(h) => Some(h),
            Err(_) => return HttpResponse::error(500, "INTERNAL", "خطای داخلی"),
        }
    } else {
        None
    };

    let mut updated = None;
    let mut deactivated = false;
    let mut acc_id = String::new();
    for a in s.array_mut("admins") {
        if a.get_str("id") == Some(id) {
            acc_id = a.get_str("account_id").unwrap_or("").to_owned();
            if let Some(name) = body.get_str("display_name") {
                a.set("display_name", Json::from(name.trim()));
            }
            if let Some(v) = body.get_bool("is_active") {
                a.set("is_active", Json::from(v));
                if !v {
                    deactivated = true;
                }
            }
            if let Some(v) = body.get_bool("allow_file_transfer") {
                a.set("allow_file_transfer", Json::from(v));
            }
            if let Some(v) = body.get_bool("allow_clipboard") {
                a.set("allow_clipboard", Json::from(v));
            }
            if let Some(v) = body.get_u32("max_live_users") {
                a.set("max_live_users", Json::from(v));
            }
            if let Some(v) = body.get_u32("max_concurrent_sessions") {
                a.set("max_concurrent_sessions", Json::from(v));
            }
            updated = Some(a.clone());
            break;
        }
    }
    if !acc_id.is_empty() {
        if let Some(acc) = s.find_account_mut(&acc_id) {
            if let Some(name) = body.get_str("display_name") {
                acc.set("full_name", Json::from(name.trim()));
            }
            if let Some(ph) = body.get_str("phone") {
                acc.set("phone", Json::from(ph.trim()));
            }
            if let Some(tg) = body.get_str("telegram") {
                acc.set("telegram", Json::from(tg.trim()));
            }
            if let Some(h) = new_pass_hash {
                acc.set("password_hash", Json::from(h));
            }
        }
    }
    if deactivated {
        let now = now_unix_secs();
        for sess in s.array_mut("remote_sessions") {
            if sess.get_str("admin_id") == Some(id) && sess.get_str("result") == Some("active") {
                sess.set("result", Json::from("policy_terminated"));
                sess.set("ended_at", Json::from(now));
            }
        }
    }
    match updated {
        Some(adm) => {
            s.audit(Some(actor_id), role, "admin.updated", id, &req.remote_ip, Json::obj());
            let _ = s.save();
            HttpResponse::json(200, &adm)
        }
        None => HttpResponse::error(404, "NOT_FOUND", "مدیر یافت نشد."),
    }
}

fn handle_list_users(store: &SharedStore, req: &HttpRequest, actor_id: &str, role: &str) -> HttpResponse {
    let s = store.lock().unwrap();
    let live_map = s.live_counts_map();
    let pid_filter = req.query_param("public_id");
    let presence_filter = req.query_param("presence");
    let my_reseller_id = s
        .array("resellers")
        .iter()
        .find(|r| r.get_str("account_id") == Some(actor_id))
        .and_then(|r| r.get_str("id"))
        .map(|x| x.to_owned());
    let my_admin_id = s
        .array("admins")
        .iter()
        .find(|a| a.get_str("account_id") == Some(actor_id))
        .and_then(|a| a.get_str("id"))
        .map(|x| x.to_owned());

    let items: Vec<Json> = s
        .array("users")
        .iter()
        .filter(|u| match role {
            "root_admin" => true,
            "reseller" => my_reseller_id.as_deref() == u.get_str("reseller_id"),
            "admin" => my_admin_id.as_deref() == u.get_str("admin_id"),
            _ => u.get_str("account_id") == Some(actor_id),
        })
        .filter(|u| pid_filter.map_or(true, |p| u.get_str("public_id") == Some(p)))
        .filter(|u| {
            let Some(pf) = presence_filter else { return true };
            let uid = u.get_str("id").unwrap_or("");
            let is_live = live_map.contains_key(uid);
            match pf {
                "live" => is_live,
                "offline" => !is_live,
                _ => true,
            }
        })
        .map(|u| {
            let mut o = u.clone();
            let uid = u.get_str("id").unwrap_or("");
            let state = if live_map.contains_key(uid) { "live" } else { "offline" };
            o.set("presence", Json::from(state));
            if let Some(acc) = u
                .get_str("account_id")
                .filter(|aid| !aid.is_empty())
                .and_then(|aid| s.find_account_by_id(aid))
            {
                o.set("full_name", Json::from(acc.get_str("full_name").unwrap_or("")));
                o.set("email", Json::from(acc.get_str("email").unwrap_or("")));
            } else if u.get_bool("is_guest").unwrap_or(false) {
                let host = u.get_str("hostname").unwrap_or("").trim();
                let label = if host.is_empty() {
                    "دستگاه مهمان (بدون ورود)".to_owned()
                } else {
                    format!("{host} (مهمان)")
                };
                o.set("full_name", Json::from(label));
                o.set("email", Json::from(""));
            }
            let aid = u.get_str("admin_id").unwrap_or("");
            let aname = if aid == "root" {
                "مدیر ارشد (root)".to_owned()
            } else {
                s.array("admins")
                    .iter()
                    .find(|a| a.get_str("id") == Some(aid))
                    .and_then(|a| a.get_str("display_name"))
                    .unwrap_or(aid)
                    .to_owned()
            };
            o.set("admin_name", Json::from(aname));
            o
        })
        .collect();
    let mut out = Json::obj();
    out.set("items", Json::Array(items));
    HttpResponse::json(200, &out)
}

fn handle_create_user(store: &SharedStore, req: &HttpRequest, actor_id: &str, role: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller" | "admin") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let full_name = body
        .get_str("full_name")
        .or_else(|| body.get_str("display_name"))
        .unwrap_or("")
        .trim();
    let email = body.get_str("email").unwrap_or("").trim().to_lowercase();
    let password = body.get_str("password").unwrap_or("");
    if full_name.is_empty() || !email.contains('@') || password.len() < 10 {
        return HttpResponse::error(
            400,
            "VALIDATION_ERROR",
            "اطلاعات کاربر ناقص یا نامعتبر است (رمز حداقل ۱۰ کاراکتر).",
        );
    }

    let s = store.lock().unwrap();
    let (admin_id, reseller_id, admin_name) = if role == "admin" {
        match s
            .array("admins")
            .iter()
            .find(|a| a.get_str("account_id") == Some(actor_id))
            .cloned()
        {
            Some(a) => {
                if !a.get_bool("is_active").unwrap_or(false) {
                    return HttpResponse::error(403, "ADMIN_INACTIVE", "مدیر مربوطه غیرفعال است.");
                }
                (
                    a.get_str("id").unwrap_or("").to_owned(),
                    a.get_str("reseller_id").unwrap_or("").to_owned(),
                    a.get_str("display_name").unwrap_or("").to_owned(),
                )
            }
            None => return HttpResponse::error(403, "FORBIDDEN_SCOPE", "مدیر یافت نشد."),
        }
    } else {
        let my_reseller_id = if role == "reseller" {
            match s
                .array("resellers")
                .iter()
                .find(|r| r.get_str("account_id") == Some(actor_id))
                .and_then(|r| r.get_str("id"))
                .map(|x| x.to_owned())
            {
                Some(id) => Some(id),
                None => return HttpResponse::error(403, "FORBIDDEN_SCOPE", "ریسلر یافت نشد."),
            }
        } else {
            None
        };
        let raw_admin = body
            .get_str("admin_id")
            .or_else(|| body.get_str("admin"))
            .or_else(|| body.get_str("admin_name"))
            .unwrap_or("");
        match s.resolve_admin_ref(raw_admin) {
            Ok(None) => {
                if role != "root_admin" {
                    return HttpResponse::error(
                        403,
                        "FORBIDDEN_SCOPE",
                        "فقط مدیر ارشد می‌تواند کاربر را مستقیماً زیرمجموعه root ایجاد کند.",
                    );
                }
                ("root".to_owned(), "root".to_owned(), "مدیر ارشد (root)".to_owned())
            }
            Ok(Some(adm)) => {
                let adm_res_id = adm.get_str("reseller_id").unwrap_or("").to_owned();
                if let Some(ref my_rid) = my_reseller_id {
                    if adm_res_id != *my_rid {
                        return HttpResponse::error(
                            403,
                            "FORBIDDEN_SCOPE",
                            "این مدیر زیرمجموعه شما نیست.",
                        );
                    }
                }
                if !adm.get_bool("is_active").unwrap_or(false) {
                    return HttpResponse::error(403, "ADMIN_INACTIVE", "مدیر مربوطه غیرفعال است.");
                }
                (
                    adm.get_str("id").unwrap_or("").to_owned(),
                    adm_res_id,
                    adm.get_str("display_name").unwrap_or("").to_owned(),
                )
            }
            Err("empty") => {
                return HttpResponse::error(
                    400,
                    "VALIDATION_ERROR",
                    "نام یا شناسه مدیر (یا root برای مدیر ارشد) را وارد کنید.",
                )
            }
            Err("ambiguous") => {
                return HttpResponse::error(
                    409,
                    "AMBIGUOUS_ADMIN",
                    "بیش از یک مدیر با این نام وجود دارد؛ از شناسه یا ایمیل مدیر استفاده کنید.",
                )
            }
            Err(_) => {
                return HttpResponse::error(
                    404,
                    "ADMIN_NOT_FOUND",
                    "مدیر مشخص‌شده یافت نشد (نام، ایمیل یا شناسه مدیر یا root را وارد کنید).",
                )
            }
        }
    };

    if s.is_email_taken(&email) {
        return HttpResponse::error(409, "EMAIL_EXISTS", "این ایمیل قبلاً در سامانه ثبت شده است.");
    }
    let public_id = match s.allocate_public_id() {
        Ok(pid) => pid,
        Err(e) => return HttpResponse::error(500, "ID_ALLOC_FAILED", &e),
    };
    drop(s);

    // Hash password & security code OUTSIDE the global store mutex so concurrent requests stay fast.
    let pass_hash = match hash_secret(password) {
        Ok(h) => h,
        Err(_) => return HttpResponse::error(500, "INTERNAL", "خطای داخلی"),
    };
    let (sec_code, sec_hash) = Store::generate_security_code("user").unwrap_or_default();

    let mut s = store.lock().unwrap();
    if s.is_email_taken(&email) {
        return HttpResponse::error(409, "EMAIL_EXISTS", "این ایمیل قبلاً در سامانه ثبت شده است.");
    }
    let now = now_unix_secs();
    let acc_id = random_uuid_v4();
    let mut acc = Json::obj();
    acc.set("id", Json::from(acc_id.clone()));
    acc.set("role", Json::from("user"));
    acc.set("full_name", Json::from(full_name));
    acc.set("email", Json::from(email.clone()));
    acc.set("email_verified", Json::from(true));
    acc.set("phone", Json::from(""));
    acc.set("phone_verified", Json::from(false));
    acc.set("telegram", Json::from(""));
    acc.set("telegram_verified", Json::from(false));
    acc.set("preferred_mfa_channel", Json::from("email"));
    acc.set("password_hash", Json::from(pass_hash));
    acc.set("totp_enabled", Json::from(false));
    acc.set("totp_secret", Json::from(""));
    acc.set("status", Json::from("active"));
    acc.set("lockout_strikes", Json::from(0u32));
    acc.set("created_at", Json::from(now));
    s.push("accounts", acc);

    let user_id = random_uuid_v4();
    let mut user = Json::obj();
    user.set("id", Json::from(user_id.clone()));
    user.set("account_id", Json::from(acc_id));
    user.set("public_id", Json::from(public_id.clone()));
    user.set("admin_id", Json::from(admin_id));
    user.set("reseller_id", Json::from(reseller_id));
    user.set("is_active", Json::from(true));
    user.set("last_activity_at", Json::from(now));
    user.set("created_at", Json::from(now));
    s.push("users", user.clone());

    if !sec_code.is_empty() {
        s.insert_security_code_hashed("user", &user_id, &sec_code, sec_hash);
    }
    s.audit(Some(actor_id), role, "user.created", &public_id, &req.remote_ip, Json::obj());
    let _ = s.save();

    user.set("full_name", Json::from(full_name));
    user.set("email", Json::from(email));
    user.set("admin_name", Json::from(admin_name));
    user.set("presence", Json::from("offline"));
    user.set("security_code_once", Json::from(sec_code));
    HttpResponse::json(201, &user)
}

fn handle_get_user(store: &SharedStore, id: &str, actor_id: &str, role: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller" | "admin") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let s = store.lock().unwrap();
    let my_reseller_id = s
        .array("resellers")
        .iter()
        .find(|r| r.get_str("account_id") == Some(actor_id))
        .and_then(|r| r.get_str("id"))
        .map(|x| x.to_owned());
    let my_admin_id = s
        .array("admins")
        .iter()
        .find(|a| a.get_str("account_id") == Some(actor_id))
        .and_then(|a| a.get_str("id"))
        .map(|x| x.to_owned());
    let Some(u) = s.array("users").iter().find(|u| u.get_str("id") == Some(id)) else {
        return HttpResponse::error(404, "NOT_FOUND", "کاربر یافت نشد.");
    };
    let allowed = match role {
        "root_admin" => true,
        "reseller" => my_reseller_id.as_deref() == u.get_str("reseller_id"),
        "admin" => my_admin_id.as_deref() == u.get_str("admin_id"),
        _ => false,
    };
    if !allowed {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "این کاربر زیرمجموعه شما نیست.");
    }
    let mut o = u.clone();
    let live_map = s.live_counts_map();
    o.set("presence", Json::from(if live_map.contains_key(id) { "live" } else { "offline" }));
    if let Some(acc) = u.get_str("account_id").filter(|x| !x.is_empty()).and_then(|aid| s.find_account_by_id(aid)) {
        o.set("full_name", Json::from(acc.get_str("full_name").unwrap_or("")));
        o.set("email", Json::from(acc.get_str("email").unwrap_or("")));
        o.set("phone", Json::from(acc.get_str("phone").unwrap_or("")));
        o.set("telegram", Json::from(acc.get_str("telegram").unwrap_or("")));
        o.set("last_login_at", Json::from(acc.get_u64("last_login_at").unwrap_or(0)));
    } else if u.get_bool("is_guest").unwrap_or(false) {
        o.set("full_name", Json::from(u.get_str("hostname").unwrap_or("دستگاه مهمان")));
        o.set("email", Json::from(""));
    }
    let aid = u.get_str("admin_id").unwrap_or("root");
    let aname = if aid == "root" {
        "مدیر ارشد (root)".to_owned()
    } else {
        s.array("admins").iter().find(|a| a.get_str("id") == Some(aid)).and_then(|a| a.get_str("display_name")).unwrap_or(aid).to_owned()
    };
    let rid = u.get_str("reseller_id").unwrap_or("root");
    let rname = if rid == "root" {
        "مدیر ارشد (root)".to_owned()
    } else {
        s.array("resellers").iter().find(|r| r.get_str("id") == Some(rid)).and_then(|r| r.get_str("display_name")).unwrap_or(rid).to_owned()
    };
    let dev_count = s.array("devices").iter().filter(|d| d.get_str("user_id") == Some(id)).count();
    let last_ip = s.array("devices").iter().find(|d| d.get_str("user_id") == Some(id)).and_then(|d| d.get_str("last_ip")).unwrap_or("");
    o.set("admin_name", Json::from(aname));
    o.set("reseller_name", Json::from(rname));
    o.set("devices_count", Json::from(dev_count));
    o.set("last_ip", Json::from(last_ip));
    HttpResponse::json(200, &o)
}

fn handle_patch_user(store: &SharedStore, req: &HttpRequest, id: &str, actor_id: &str, role: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller" | "admin") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let mut s = store.lock().unwrap();
    let my_reseller_id = s
        .array("resellers")
        .iter()
        .find(|r| r.get_str("account_id") == Some(actor_id))
        .and_then(|r| r.get_str("id"))
        .map(|x| x.to_owned());
    let my_admin_id = s
        .array("admins")
        .iter()
        .find(|a| a.get_str("account_id") == Some(actor_id))
        .and_then(|a| a.get_str("id"))
        .map(|x| x.to_owned());
    let Some(existing) = s.array("users").iter().find(|u| u.get_str("id") == Some(id)).cloned() else {
        return HttpResponse::error(404, "NOT_FOUND", "کاربر یافت نشد.");
    };
    let allowed = match role {
        "root_admin" => true,
        "reseller" => my_reseller_id.as_deref() == existing.get_str("reseller_id"),
        "admin" => my_admin_id.as_deref() == existing.get_str("admin_id"),
        _ => false,
    };
    if !allowed {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "این کاربر زیرمجموعه شما نیست.");
    }

    let new_owner = if matches!(role, "root_admin" | "reseller") {
        if let Some(raw_adm) = body
            .get_str("admin_id")
            .or_else(|| body.get_str("admin_name"))
            .filter(|x| !x.trim().is_empty())
        {
            match s.resolve_admin_ref(raw_adm) {
                Ok(None) if role == "root_admin" => Some(("root".to_owned(), "root".to_owned())),
                Ok(None) => return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد می‌تواند به root منتقل کند."),
                Ok(Some(adm)) => {
                    let rid = adm.get_str("reseller_id").unwrap_or("").to_owned();
                    if role == "reseller" && my_reseller_id.as_deref() != Some(rid.as_str()) {
                        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "این مدیر زیرمجموعه شما نیست.");
                    }
                    Some((adm.get_str("id").unwrap_or("").to_owned(), rid))
                }
                Err(_) => return HttpResponse::error(404, "ADMIN_NOT_FOUND", "مدیر مشخص‌شده یافت نشد."),
            }
        } else {
            None
        }
    } else {
        None
    };

    let new_pass_hash = if let Some(pw) = body.get_str("password").filter(|p| !p.is_empty()) {
        if pw.len() < 10 {
            return HttpResponse::error(400, "WEAK_PASSWORD", "رمز عبور باید حداقل ۱۰ کاراکتر باشد.");
        }
        match hash_secret(pw) {
            Ok(h) => Some(h),
            Err(_) => return HttpResponse::error(500, "INTERNAL", "خطای داخلی"),
        }
    } else {
        None
    };

    let acc_id = existing.get_str("account_id").unwrap_or("").to_owned();
    for u in s.array_mut("users") {
        if u.get_str("id") == Some(id) {
            if let Some(v) = body.get_bool("is_active") {
                u.set("is_active", Json::from(v));
            }
            if let Some(name) = body.get_str("full_name").filter(|x| !x.trim().is_empty()) {
                if u.get_bool("is_guest").unwrap_or(false) {
                    u.set("hostname", Json::from(name.trim()));
                }
            }
            if let Some((aid, rid)) = &new_owner {
                u.set("admin_id", Json::from(aid.as_str()));
                u.set("reseller_id", Json::from(rid.as_str()));
            }
            break;
        }
    }
    if !acc_id.is_empty() {
        if let Some(acc) = s.find_account_mut(&acc_id) {
            if let Some(name) = body.get_str("full_name").filter(|x| !x.trim().is_empty()) {
                acc.set("full_name", Json::from(name.trim()));
            }
            if let Some(ph) = body.get_str("phone") {
                acc.set("phone", Json::from(ph.trim()));
            }
            if let Some(tg) = body.get_str("telegram") {
                acc.set("telegram", Json::from(tg.trim()));
            }
            if let Some(h) = new_pass_hash {
                acc.set("password_hash", Json::from(h));
            }
        }
    }
    s.audit(Some(actor_id), role, "user.updated", id, &client_ip(req), Json::obj());
    let _ = s.save();
    drop(s);
    handle_get_user(store, id, actor_id, role)
}

fn handle_delete_user(store: &SharedStore, id: &str, actor_id: &str, role: &str, ip: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller" | "admin") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let mut s = store.lock().unwrap();
    let my_reseller_id = s
        .array("resellers")
        .iter()
        .find(|r| r.get_str("account_id") == Some(actor_id))
        .and_then(|r| r.get_str("id"))
        .map(|x| x.to_owned());
    let my_admin_id = s
        .array("admins")
        .iter()
        .find(|a| a.get_str("account_id") == Some(actor_id))
        .and_then(|a| a.get_str("id"))
        .map(|x| x.to_owned());
    let mut retired = None;
    let idx = s.array("users").iter().position(|u| u.get_str("id") == Some(id));
    if let Some(i) = idx {
        let allowed = match role {
            "root_admin" => true,
            "reseller" => my_reseller_id.as_deref() == s.array("users")[i].get_str("reseller_id"),
            "admin" => my_admin_id.as_deref() == s.array("users")[i].get_str("admin_id"),
            _ => false,
        };
        if !allowed {
            return HttpResponse::error(403, "FORBIDDEN_SCOPE", "این کاربر زیرمجموعه شما نیست.");
        }
        let removed = s.array_mut("users").remove(i);
        if let Some(pid) = removed.get_str("public_id") {
            let mut ret = Json::obj();
            ret.set("public_id", Json::from(pid));
            ret.set("original_user", Json::from(id));
            ret.set("retired_at", Json::from(now_unix_secs()));
            s.push("retired_public_ids", ret);
            retired = Some(pid.to_owned());
        }
        if let Some(aid) = removed.get_str("account_id").filter(|x| !x.is_empty()) {
            if let Some(a) = s.find_account_mut(aid) {
                a.set("status", Json::from("deleted"));
            }
        }
    } else {
        return HttpResponse::error(404, "NOT_FOUND", "کاربر یافت نشد.");
    }
    s.audit(Some(actor_id), role, "user.deleted_id_retired", id, ip, Json::obj());
    let _ = s.save();
    let mut out = Json::obj();
    out.set("retired_public_id", Json::from(retired.unwrap_or_default()));
    HttpResponse::json(200, &out)
}

fn handle_list_devices(store: &SharedStore, actor_id: &str, role: &str) -> HttpResponse {
    let s = store.lock().unwrap();
    let my_user_id = s
        .array("users")
        .iter()
        .find(|u| u.get_str("account_id") == Some(actor_id))
        .and_then(|u| u.get_str("id"))
        .map(|x| x.to_owned());
    let items: Vec<Json> = s
        .array("devices")
        .iter()
        .filter(|d| role == "root_admin" || my_user_id.as_deref() == d.get_str("user_id"))
        .cloned()
        .collect();
    let mut out = Json::obj();
    out.set("items", Json::Array(items));
    HttpResponse::json(200, &out)
}

fn is_loopback_ip(ip: &str) -> bool {
    let t = ip.trim();
    t.is_empty() || t == "127.0.0.1" || t == "::1" || t == "localhost" || t.starts_with("127.")
}

fn is_valid_ip_str(ip: &str) -> bool {
    let t = ip.trim();
    !t.is_empty() && t.len() <= 64 && t.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':'))
}

fn effective_device_ip(req: &HttpRequest, body_lan_ip: Option<&str>) -> String {
    let real = client_ip(req);
    if is_loopback_ip(&real) {
        if let Some(lan) = body_lan_ip.map(|s| s.trim()) {
            if is_valid_ip_str(lan) && !is_loopback_ip(lan) {
                return lan.to_owned();
            }
        }
    }
    real
}

/// Promotes a verified guest device's 12-digit `public_id` onto the logged-in user account
/// so the peer's guest number becomes its permanent number (when the user has no other bound device).
fn maybe_adopt_guest_id(s: &mut Store, user_id: &str, dev_uid: &str, dev_token: &str) -> Option<String> {
    if dev_uid.is_empty() || dev_uid.starts_with("user-") {
        return None;
    }
    let guest_idx = s.array("users").iter().position(|u| {
        u.get_str("device_uid") == Some(dev_uid)
            && u.get_bool("is_guest").unwrap_or(false)
            && u.get_str("id") != Some(user_id)
    })?;
    let guest = s.array("users")[guest_idx].clone();
    let stored_hash = guest.get_str("device_token_hash").unwrap_or("");
    if !stored_hash.is_empty() {
        if dev_token.is_empty() {
            return None;
        }
        let got_hash = Store::hash_key(dev_token);
        if !nr_crypto::constant_time_eq(stored_hash.as_bytes(), got_hash.as_bytes()) {
            return None;
        }
    }
    // Don't steal/replace if the account is already bound to a different PC device
    let has_other_device = s.array("devices").iter().any(|d| {
        d.get_str("user_id") == Some(user_id) && d.get_str("device_uid") != Some(dev_uid)
    });
    if has_other_device {
        return None;
    }
    let guest_pid = guest.get_str("public_id").filter(|p| !p.is_empty())?.to_owned();
    let old_pid = s
        .array("users")
        .iter()
        .find(|u| u.get_str("id") == Some(user_id))
        .and_then(|u| u.get_str("public_id"))
        .unwrap_or("")
        .to_owned();

    // Retire old unused user public_id so IDs are never recycled
    if !old_pid.is_empty() && old_pid != guest_pid {
        let mut ret = Json::obj();
        ret.set("public_id", Json::from(old_pid));
        ret.set("retired_at", Json::from(now_unix_secs()));
        ret.set("reason", Json::from("adopted_guest_id"));
        s.push("retired_public_ids", ret);
    }

    // Update user record to adopt the guest's 12-digit ID & device ownership
    let mut updated = false;
    for u in s.array_mut("users") {
        if u.get_str("id") == Some(user_id) {
            u.set("public_id", Json::from(guest_pid.clone()));
            u.set("device_uid", Json::from(dev_uid));
            if !stored_hash.is_empty() {
                u.set("device_token_hash", Json::from(stored_hash));
            }
            updated = true;
            break;
        }
    }
    if !updated {
        return None;
    }
    // Remove duplicate guest user row & re-point device record to the real user
    s.array_mut("users").remove(guest_idx);
    for d in s.array_mut("devices") {
        if d.get_str("device_uid") == Some(dev_uid) {
            d.set("user_id", Json::from(user_id));
        }
    }
    Some(guest_pid)
}

fn upsert_user_device(
    s: &mut Store,
    user_id: &str,
    device_uid: &str,
    hostname: &str,
    ip: &str,
    now: u64,
) {
    let mut found = false;
    for d in s.array_mut("devices") {
        if d.get_str("user_id") == Some(user_id)
            && (d.get_str("device_uid") == Some(device_uid) || device_uid.starts_with("user-"))
        {
            d.set("last_seen_at", Json::from(now));
            if !ip.is_empty() {
                d.set("last_ip", Json::from(ip));
            }
            if !hostname.is_empty() {
                d.set("display_name", Json::from(hostname));
            }
            found = true;
            break;
        }
    }
    if !found {
        let mut dev = Json::obj();
        dev.set("id", Json::from(random_uuid_v4()));
        dev.set("user_id", Json::from(user_id));
        dev.set("device_uid", Json::from(device_uid));
        dev.set("display_name", Json::from(if hostname.is_empty() { "Windows PC" } else { hostname }));
        dev.set("os_name", Json::from("Windows"));
        dev.set("client_version", Json::from(env!("CARGO_PKG_VERSION")));
        dev.set("unattended_enabled", Json::from(false));
        dev.set("is_revoked", Json::from(false));
        dev.set("last_seen_at", Json::from(now));
        dev.set("last_ip", Json::from(ip));
        s.push("devices", dev);
    }
}

fn handle_user_heartbeat(store: &SharedStore, req: &HttpRequest, actor_id: &str) -> HttpResponse {
    let body = parse_body(req).unwrap_or_else(|_| Json::obj());
    let dev_ip = effective_device_ip(req, body.get_str("lan_ip"));
    let hostname = body.get_str("hostname").unwrap_or("").trim().to_owned();
    let now = now_unix_secs();

    let mut s = store.lock().unwrap();
    let Some(user) = s
        .array("users")
        .iter()
        .find(|u| u.get_str("account_id") == Some(actor_id))
        .cloned()
    else {
        // Admin/reseller/root account without a user public_id
        let mut out = Json::obj();
        out.set("status", Json::from("live"));
        out.set("public_id", Json::from(""));
        out.set("pending_sessions", Json::Array(Vec::new()));
        return HttpResponse::json(200, &out);
    };
    let uid = user.get_str("id").unwrap_or("").to_owned();
    let public_id = user.get_str("public_id").unwrap_or("").to_owned();
    let dev_uid = body
        .get_str("device_uid")
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .map(|x| x.to_owned())
        .unwrap_or_else(|| format!("user-{uid}"));
    for u in s.array_mut("users") {
        if u.get_str("id") == Some(&uid) {
            u.set("last_activity_at", Json::from(now));
            break;
        }
    }
    let otp_hash = body
        .get_str("one_time_password_hash")
        .or_else(|| body.get_str("access_password_hash"))
        .unwrap_or("")
        .to_owned();
    let perm_hash = body.get_str("permanent_password_hash").unwrap_or("").to_owned();
    let clear_perm = body.get_bool("clear_permanent_password").unwrap_or(false);
    upsert_user_device(&mut s, &uid, &dev_uid, &hostname, &dev_ip, now);
    let hub = std::sync::Arc::clone(&s.hub);
    drop(s);
    let pending = {
        let mut h = hub.lock().unwrap();
        h.set_peer_password_hashes(&public_id, &otp_hash, &perm_hash, clear_perm);
        h.prune_stale(now);
        h.pending_for_public_id(&public_id)
    };
    let mut out = Json::obj();
    out.set("status", Json::from("live"));
    out.set("public_id", Json::from(public_id));
    out.set("pending_sessions", Json::Array(pending));
    HttpResponse::json(200, &out)
}

fn handle_claim_device_id(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let device_uid = body.get_str("device_uid").unwrap_or("").trim();
    if device_uid.len() < 8 || device_uid.len() > 128 {
        return HttpResponse::error(400, "INVALID_DEVICE_UID", "شناسه دستگاه (device_uid) نامعتبر است.");
    }
    let provided_token = body.get_str("device_token").unwrap_or("").trim();
    let hostname = body
        .get_str("hostname")
        .or_else(|| body.get_str("display_name"))
        .unwrap_or("")
        .trim();
    let os_name = body.get_str("os_name").unwrap_or("Windows").trim();
    let client_version = body
        .get_str("client_version")
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .trim();
    let dev_ip = effective_device_ip(req, body.get_str("lan_ip"));
    let otp_hash = body
        .get_str("one_time_password_hash")
        .or_else(|| body.get_str("access_password_hash"))
        .unwrap_or("")
        .to_owned();
    let perm_hash = body.get_str("permanent_password_hash").unwrap_or("").to_owned();
    let clear_perm = body.get_bool("clear_permanent_password").unwrap_or(false);
    let now = now_unix_secs();

    let mut s = store.lock().unwrap();
    if let Some(existing) = s
        .array("users")
        .iter()
        .find(|u| u.get_str("device_uid") == Some(device_uid))
        .cloned()
    {
        let stored_hash = existing.get_str("device_token_hash").unwrap_or("");
        if !stored_hash.is_empty() {
            let provided_hash = Store::hash_key(provided_token);
            if provided_token.is_empty()
                || !nr_crypto::constant_time_eq(stored_hash.as_bytes(), provided_hash.as_bytes())
            {
                return HttpResponse::error(403, "INVALID_DEVICE_TOKEN", "توکن دستگاه نامعتبر است.");
            }
        }
        let user_id = existing.get_str("id").unwrap_or("").to_owned();
        let public_id = existing.get_str("public_id").unwrap_or("").to_owned();
        let admin_id = existing.get_str("admin_id").unwrap_or("root").to_owned();
        let reseller_id = existing.get_str("reseller_id").unwrap_or("root").to_owned();

        for u in s.array_mut("users") {
            if u.get_str("id") == Some(&user_id) {
                u.set("last_activity_at", Json::from(now));
                if !hostname.is_empty() {
                    u.set("hostname", Json::from(hostname));
                }
                break;
            }
        }
        let mut found_dev = false;
        for d in s.array_mut("devices") {
            if d.get_str("device_uid") == Some(device_uid) {
                d.set("last_seen_at", Json::from(now));
                d.set("last_ip", Json::from(dev_ip.clone()));
                d.set("client_version", Json::from(client_version));
                if !hostname.is_empty() {
                    d.set("display_name", Json::from(hostname));
                }
                found_dev = true;
                break;
            }
        }
        if !found_dev {
            let mut dev = Json::obj();
            dev.set("id", Json::from(random_uuid_v4()));
            dev.set("user_id", Json::from(user_id));
            dev.set("device_uid", Json::from(device_uid));
            dev.set("display_name", Json::from(if hostname.is_empty() { "Guest PC" } else { hostname }));
            dev.set("os_name", Json::from(os_name));
            dev.set("client_version", Json::from(client_version));
            dev.set("unattended_enabled", Json::from(false));
            dev.set("is_revoked", Json::from(false));
            dev.set("last_seen_at", Json::from(now));
            dev.set("last_ip", Json::from(dev_ip.clone()));
            s.push("devices", dev);
        }
        let _ = s.save();
        s.hub
            .lock()
            .unwrap()
            .set_peer_password_hashes(&public_id, &otp_hash, &perm_hash, clear_perm);

        let mut out = Json::obj();
        out.set("public_id", Json::from(public_id));
        out.set("device_uid", Json::from(device_uid));
        out.set("admin_id", Json::from(admin_id));
        out.set("reseller_id", Json::from(reseller_id));
        out.set("is_guest", Json::from(true));
        out.set("presence", Json::from("live"));
        return HttpResponse::json(200, &out);
    }

    let public_id = match s.allocate_public_id() {
        Ok(pid) => pid,
        Err(e) => return HttpResponse::error(500, "ID_ALLOC_FAILED", &e),
    };
    let token_raw = random_bytes(24).unwrap_or_else(|_| vec![7u8; 24]);
    let device_token = hex_encode(&token_raw);
    let token_hash = Store::hash_key(&device_token);

    let user_id = random_uuid_v4();
    let mut user = Json::obj();
    user.set("id", Json::from(user_id.clone()));
    user.set("account_id", Json::from(""));
    user.set("public_id", Json::from(public_id.clone()));
    user.set("admin_id", Json::from("root"));
    user.set("reseller_id", Json::from("root"));
    user.set("is_active", Json::from(true));
    user.set("is_guest", Json::from(true));
    user.set("device_uid", Json::from(device_uid));
    user.set("device_token_hash", Json::from(token_hash));
    user.set("hostname", Json::from(hostname));
    user.set("last_activity_at", Json::from(now));
    user.set("created_at", Json::from(now));
    s.push("users", user);

    let mut dev = Json::obj();
    dev.set("id", Json::from(random_uuid_v4()));
    dev.set("user_id", Json::from(user_id));
    dev.set("device_uid", Json::from(device_uid));
    dev.set("display_name", Json::from(if hostname.is_empty() { "Guest PC" } else { hostname }));
    dev.set("os_name", Json::from(os_name));
    dev.set("client_version", Json::from(client_version));
    dev.set("unattended_enabled", Json::from(false));
    dev.set("is_revoked", Json::from(false));
    dev.set("last_seen_at", Json::from(now));
    dev.set("last_ip", Json::from(dev_ip.clone()));
    s.push("devices", dev);

        s.audit(None, "guest", "identity.guest_id_assigned", &public_id, &dev_ip, Json::obj());
    let _ = s.save();
    s.hub
        .lock()
        .unwrap()
        .set_peer_password_hashes(&public_id, &otp_hash, &perm_hash, clear_perm);

    let mut out = Json::obj();
    out.set("public_id", Json::from(public_id));
    out.set("device_uid", Json::from(device_uid));
    out.set("device_token", Json::from(device_token));
    out.set("admin_id", Json::from("root"));
    out.set("reseller_id", Json::from("root"));
    out.set("is_guest", Json::from(true));
    out.set("presence", Json::from("live"));
    HttpResponse::json(201, &out)
}

fn handle_guest_heartbeat(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let device_uid = body.get_str("device_uid").unwrap_or("").trim();
    let provided_token = body.get_str("device_token").unwrap_or("").trim();
    if device_uid.is_empty() || provided_token.is_empty() {
        return HttpResponse::error(400, "VALIDATION_ERROR", "device_uid و device_token الزامی هستند.");
    }
    let now = now_unix_secs();
    let provided_hash = Store::hash_key(provided_token);

    let mut s = store.lock().unwrap();
    let user_opt = s
        .array("users")
        .iter()
        .find(|u| u.get_str("device_uid") == Some(device_uid))
        .cloned();
    let user = match user_opt {
        Some(u) => u,
        None => return HttpResponse::error(404, "DEVICE_NOT_FOUND", "دستگاه یافت نشد."),
    };
    let stored_hash = user.get_str("device_token_hash").unwrap_or("");
    if stored_hash.is_empty()
        || !nr_crypto::constant_time_eq(stored_hash.as_bytes(), provided_hash.as_bytes())
    {
        return HttpResponse::error(403, "INVALID_DEVICE_TOKEN", "توکن دستگاه نامعتبر است.");
    }
    let uid = user.get_str("id").unwrap_or("").to_owned();
    let public_id = user.get_str("public_id").unwrap_or("").to_owned();
    for u in s.array_mut("users") {
        if u.get_str("id") == Some(&uid) {
            u.set("last_activity_at", Json::from(now));
            break;
        }
    }
    let dev_ip = effective_device_ip(req, body.get_str("lan_ip"));
    for d in s.array_mut("devices") {
        if d.get_str("device_uid") == Some(device_uid) {
            d.set("last_seen_at", Json::from(now));
            d.set("last_ip", Json::from(dev_ip.clone()));
            break;
        }
    }
    let otp_hash = body
        .get_str("one_time_password_hash")
        .or_else(|| body.get_str("access_password_hash"))
        .unwrap_or("")
        .to_owned();
    let perm_hash = body.get_str("permanent_password_hash").unwrap_or("").to_owned();
    let clear_perm = body.get_bool("clear_permanent_password").unwrap_or(false);
    let hub = std::sync::Arc::clone(&s.hub);
    drop(s);
    let pending = {
        let mut h = hub.lock().unwrap();
        h.set_peer_password_hashes(&public_id, &otp_hash, &perm_hash, clear_perm);
        h.prune_stale(now);
        h.pending_for_public_id(&public_id)
    };

    let mut out = Json::obj();
    out.set("status", Json::from("live"));
    out.set("public_id", Json::from(public_id));
    out.set("pending_sessions", Json::Array(pending));
    HttpResponse::json(200, &out)
}

fn handle_register_device(store: &SharedStore, req: &HttpRequest, actor_id: &str, role: &str) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let mut s = store.lock().unwrap();
    let user_id = match s
        .array("users")
        .iter()
        .find(|u| u.get_str("account_id") == Some(actor_id))
        .and_then(|u| u.get_str("id"))
        .map(|x| x.to_owned())
    {
        Some(id) => id,
        None => return HttpResponse::error(400, "USER_NOT_FOUND", "پروفایل کاربری یافت نشد."),
    };
    let now = now_unix_secs();
    let dev_uid = body.get_str("device_uid").unwrap_or("unknown");
    let mut dev = Json::obj();
    dev.set("id", Json::from(random_uuid_v4()));
    dev.set("user_id", Json::from(user_id));
    dev.set("device_uid", Json::from(dev_uid));
    dev.set("display_name", Json::from(body.get_str("display_name").unwrap_or("Windows PC")));
    dev.set("os_name", Json::from(body.get_str("os_name").unwrap_or("Windows")));
    dev.set("client_version", Json::from(body.get_str("client_version").unwrap_or("0.1.0")));
    dev.set("unattended_enabled", Json::from(false));
    dev.set("is_revoked", Json::from(false));
    dev.set("last_seen_at", Json::from(now));
    dev.set("last_ip", Json::from(req.remote_ip.clone()));
    s.push("devices", dev.clone());
    s.audit(Some(actor_id), role, "device.registered", dev_uid, &req.remote_ip, Json::obj());
    let _ = s.save();
    HttpResponse::json(201, &dev)
}

fn handle_set_unattended(store: &SharedStore, req: &HttpRequest, dev_id: &str, actor_id: &str, enable: bool) -> HttpResponse {
    let mut s = store.lock().unwrap();
    let pass_hash = if enable {
        let body = match parse_body(req) {
            Ok(b) => b,
            Err(r) => return r,
        };
        let pw = body.get_str("password").unwrap_or("");
        if pw.len() < 8 {
            return HttpResponse::error(400, "WEAK_PASSWORD", "رمز دسترسی بدون حضور باید حداقل ۸ کاراکتر باشد.");
        }
        match hash_secret(pw) {
            Ok(h) => Some(h),
            Err(_) => return HttpResponse::error(500, "INTERNAL", "خطای داخلی"),
        }
    } else {
        None
    };

    let mut found = false;
    for d in s.array_mut("devices") {
        if d.get_str("id") == Some(dev_id) {
            d.set("unattended_enabled", Json::from(enable));
            if let Some(h) = &pass_hash {
                d.set("unattended_verifier_hash", Json::from(h.clone()));
            } else {
                d.set("unattended_verifier_hash", Json::from(""));
            }
            found = true;
            break;
        }
    }
    if !found {
        return HttpResponse::error(404, "NOT_FOUND", "دستگاه یافت نشد.");
    }
    s.audit(Some(actor_id), "user", "device.unattended_updated", dev_id, &req.remote_ip, Json::obj());
    let _ = s.save();
    if enable {
        let mut out = Json::obj();
        out.set("unattended_enabled", Json::from(true));
        HttpResponse::json(200, &out)
    } else {
        HttpResponse::no_content()
    }
}

fn handle_list_sessions(store: &SharedStore, actor_id: &str, role: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller" | "admin") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let s = store.lock().unwrap();
    let my_reseller_id = s
        .array("resellers")
        .iter()
        .find(|r| r.get_str("account_id") == Some(actor_id))
        .and_then(|r| r.get_str("id"))
        .map(|x| x.to_owned());
    let my_admin_id = s
        .array("admins")
        .iter()
        .find(|a| a.get_str("account_id") == Some(actor_id))
        .and_then(|a| a.get_str("id"))
        .map(|x| x.to_owned());
    let items: Vec<Json> = s
        .array("remote_sessions")
        .iter()
        .filter(|sess| match role {
            "root_admin" => true,
            "reseller" => my_reseller_id.as_deref() == sess.get_str("reseller_id"),
            "admin" => my_admin_id.as_deref() == sess.get_str("admin_id"),
            _ => false,
        })
        .cloned()
        .collect();
    let mut out = Json::obj();
    out.set("items", Json::Array(items));
    HttpResponse::json(200, &out)
}

fn handle_guest_session_request(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let device_uid = body.get_str("device_uid").unwrap_or("").trim();
    let device_token = body.get_str("device_token").unwrap_or("").trim();
    let target_pid = body.get_str("target_public_id").unwrap_or("").trim();
    if device_uid.is_empty() || device_token.is_empty() {
        return HttpResponse::error(400, "VALIDATION_ERROR", "شناسه و توکن دستگاه الزامی هستند.");
    }
    if nr_proto::PublicId::parse(target_pid).is_err() {
        return HttpResponse::error(400, "INVALID_PUBLIC_ID", "شناسه مقصد باید دقیقاً ۱۲ رقم باشد.");
    }
    let provided_hash = Store::hash_key(device_token);
    let mut s = store.lock().unwrap();
    let guest_user = match s
        .array("users")
        .iter()
        .find(|u| u.get_str("device_uid") == Some(device_uid))
        .cloned()
    {
        Some(u) => u,
        None => return HttpResponse::error(403, "INVALID_DEVICE_TOKEN", "دستگاه ثبت نشده است."),
    };
    let stored_hash = guest_user.get_str("device_token_hash").unwrap_or("");
    if stored_hash.is_empty()
        || !nr_crypto::constant_time_eq(stored_hash.as_bytes(), provided_hash.as_bytes())
    {
        return HttpResponse::error(403, "INVALID_DEVICE_TOKEN", "توکن دستگاه نامعتبر است.");
    }
    let target_user = match s.array("users").iter().find(|u| u.get_str("public_id") == Some(target_pid)) {
        Some(u) => u.clone(),
        None => return HttpResponse::error(404, "PEER_NOT_FOUND", "دستگاه مقصد یافت نشد."),
    };
    let session_id_hex = hex_encode(&random_bytes(16).unwrap_or_else(|_| vec![1; 16]));
    let relay_id = s
        .array("relays")
        .first()
        .and_then(|r| r.get_str("node_code"))
        .unwrap_or("local-relay-01")
        .to_owned();
    let now = now_unix_secs();
    let expires_at = now + 120;
    let max_bps = 10_485_760u64;
    let sig_supporter = sign_ticket(&s.ticket_secret, &session_id_hex, "supporter", &relay_id, expires_at, max_bps);

    let supporter_id = guest_user.get_str("public_id").unwrap_or(device_uid).to_owned();
    let quality = body.get_str("quality").unwrap_or("balanced").to_owned();
    let protocol = normalize_protocol(body.get_str("protocol").unwrap_or("video_stream"));
    let access_password = body.get_str("access_password").unwrap_or("").trim().to_owned();
    let mut rec = Json::obj();
    rec.set("id", Json::from(session_id_hex.clone()));
    rec.set("supporter_account_id", Json::from(format!("guest:{supporter_id}")));
    rec.set("supportee_public_id", Json::from(target_pid));
    rec.set("admin_id", Json::from(target_user.get_str("admin_id").unwrap_or("root")));
    rec.set("reseller_id", Json::from(target_user.get_str("reseller_id").unwrap_or("root")));
    rec.set("transport_mode", Json::from(protocol.as_str()));
    rec.set("relay_id", Json::from(relay_id.clone()));
    rec.set("result", Json::from("pending"));
    rec.set("started_at", Json::from(now));
    s.push("remote_sessions", rec);
    s.audit(None, "guest", "session.guest_requested", target_pid, &req.remote_ip, Json::obj());
    let _ = s.save();

    let target_ip = s
        .array("devices")
        .iter()
        .find(|d| d.get_str("user_id") == target_user.get_str("id"))
        .and_then(|d| d.get_str("last_ip"))
        .unwrap_or("")
        .to_owned();
    let hub = std::sync::Arc::clone(&s.hub);
    drop(s);
    if !access_password.is_empty() {
        let valid = hub.lock().unwrap().verify_peer_password(target_pid, &access_password);
        if !valid {
            return HttpResponse::error(403, "PASSWORD_INVALID", "رمز عبور دستگاه مقصد نادرست است.");
        }
    }
    let (supporter_token, supportee_token, auto_accepted) = register_live_session(
        &hub,
        &session_id_hex,
        target_pid,
        &target_ip,
        &format!("مهمان ({supporter_id})"),
        &quality,
        &protocol,
        &access_password,
        now,
    );

    let mut ticket = Json::obj();
    ticket.set("session_id", Json::from(session_id_hex.clone()));
    ticket.set("role", Json::from("supporter"));
    ticket.set("relay_id", Json::from(relay_id));
    ticket.set("expires_at", Json::from(expires_at));
    ticket.set("max_bps", Json::from(max_bps));
    ticket.set("signature", Json::from(sig_supporter));

    let mut out = Json::obj();
    out.set("ticket", ticket);
    out.set("session_id", Json::from(session_id_hex));
    out.set("supporter_token", Json::from(supporter_token));
    out.set("supportee_token_issued", Json::from(!supportee_token.is_empty()));
    out.set("auto_accepted", Json::from(auto_accepted));
    out.set("state", Json::from(if auto_accepted { "active" } else { "pending" }));
    out.set("protocol", Json::from(protocol));
    out.set("target_public_id", Json::from(target_pid));
    HttpResponse::json(201, &out)
}

fn handle_request_remote_session(store: &SharedStore, req: &HttpRequest, actor_id: &str, role: &str) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let target_pid = body.get_str("target_public_id").unwrap_or("").trim();
    if nr_proto::PublicId::parse(target_pid).is_err() {
        return HttpResponse::error(400, "INVALID_PUBLIC_ID", "شناسه مقصد باید دقیقاً ۱۲ رقم باشد.");
    }
    let quality = body.get_str("quality").unwrap_or("balanced").to_owned();
    let protocol = normalize_protocol(body.get_str("protocol").unwrap_or("video_stream"));
    let access_password = body.get_str("access_password").unwrap_or("").trim().to_owned();
    let mut s = store.lock().unwrap();
    let target_user = match s.array("users").iter().find(|u| u.get_str("public_id") == Some(target_pid)) {
        Some(u) => u.clone(),
        None => return HttpResponse::error(404, "PEER_NOT_FOUND", "دستگاه مقصد یافت نشد."),
    };
    let from_label = s
        .find_account_by_id(actor_id)
        .and_then(|a| a.get_str("full_name"))
        .unwrap_or("پشتیبان")
        .to_owned();
    let session_id_hex = hex_encode(&random_bytes(16).unwrap_or_else(|_| vec![1; 16]));
    let relay_id = s
        .array("relays")
        .first()
        .and_then(|r| r.get_str("node_code"))
        .unwrap_or("local-relay-01")
        .to_owned();
    let now = now_unix_secs();
    let expires_at = now + 120;
    let max_bps = 10_485_760u64;
    let sig_supporter = sign_ticket(&s.ticket_secret, &session_id_hex, "supporter", &relay_id, expires_at, max_bps);

    let mut rec = Json::obj();
    rec.set("id", Json::from(session_id_hex.clone()));
    rec.set("supporter_account_id", Json::from(actor_id));
    rec.set("supportee_public_id", Json::from(target_pid));
    rec.set("admin_id", Json::from(target_user.get_str("admin_id").unwrap_or("")));
    rec.set("reseller_id", Json::from(target_user.get_str("reseller_id").unwrap_or("")));
    rec.set("transport_mode", Json::from(protocol.as_str()));
    rec.set("relay_id", Json::from(relay_id.clone()));
    rec.set("result", Json::from("pending"));
    rec.set("started_at", Json::from(now));
    s.push("remote_sessions", rec);
    s.audit(Some(actor_id), role, "session.requested", target_pid, &req.remote_ip, Json::obj());
    let _ = s.save();

    let target_ip = s
        .array("devices")
        .iter()
        .find(|d| d.get_str("user_id") == target_user.get_str("id"))
        .and_then(|d| d.get_str("last_ip"))
        .unwrap_or("")
        .to_owned();
    let hub = std::sync::Arc::clone(&s.hub);
    drop(s);
    if !access_password.is_empty() {
        let valid = hub.lock().unwrap().verify_peer_password(target_pid, &access_password);
        if !valid {
            return HttpResponse::error(403, "PASSWORD_INVALID", "رمز عبور دستگاه مقصد نادرست است.");
        }
    }
    let (supporter_token, _supportee_token, auto_accepted) = register_live_session(
        &hub,
        &session_id_hex,
        target_pid,
        &target_ip,
        &from_label,
        &quality,
        &protocol,
        &access_password,
        now,
    );

    let mut ticket = Json::obj();
    ticket.set("session_id", Json::from(session_id_hex.clone()));
    ticket.set("role", Json::from("supporter"));
    ticket.set("relay_id", Json::from(relay_id));
    ticket.set("expires_at", Json::from(expires_at));
    ticket.set("max_bps", Json::from(max_bps));
    ticket.set("signature", Json::from(sig_supporter));

    let mut out = Json::obj();
    out.set("ticket", ticket);
    out.set("session_id", Json::from(session_id_hex));
    out.set("supporter_token", Json::from(supporter_token));
    out.set("auto_accepted", Json::from(auto_accepted));
    out.set("state", Json::from(if auto_accepted { "active" } else { "pending" }));
    out.set("protocol", Json::from(protocol));
    out.set("target_public_id", Json::from(target_pid));
    HttpResponse::json(201, &out)
}

fn normalize_protocol(raw: &str) -> String {
    match raw.trim() {
        "vnc_frame" => "vnc_frame".to_owned(),
        "rdp" => "rdp".to_owned(),
        _ => "video_stream".to_owned(),
    }
}

fn register_live_session(
    hub: &std::sync::Arc<std::sync::Mutex<crate::store::SessionHub>>,
    session_id: &str,
    target_public_id: &str,
    target_ip: &str,
    from_label: &str,
    quality: &str,
    protocol: &str,
    access_password: &str,
    now: u64,
) -> (String, String, bool) {
    let sup_tok = hex_encode(&random_bytes(16).unwrap_or_else(|_| vec![2u8; 16]));
    let see_tok = hex_encode(&random_bytes(16).unwrap_or_else(|_| vec![3u8; 16]));
    let p2p_key_hex = hex_encode(&random_bytes(32).unwrap_or_else(|_| vec![4u8; 32]));
    let mut h = hub.lock().unwrap();
    h.prune_stale(now);
    let auto_accepted = h.verify_peer_password(target_public_id, access_password);
    h.sessions.insert(
        session_id.to_owned(),
        crate::store::LiveSession {
            session_id: session_id.to_owned(),
            target_public_id: target_public_id.to_owned(),
            target_ip: target_ip.to_owned(),
            from_label: from_label.to_owned(),
            quality: quality.to_owned(),
            protocol: normalize_protocol(protocol),
            supporter_token: sup_tok.clone(),
            supportee_token: see_tok.clone(),
            p2p_key_hex,
            supporter_candidates: Vec::new(),
            supportee_candidates: Vec::new(),
            supporter_mode: "p2p_probing".to_owned(),
            supportee_mode: "p2p_probing".to_owned(),
            supporter_rtt_ms: 0,
            supportee_rtt_ms: 0,
            state: if auto_accepted { "active" } else { "pending" }.to_owned(),
            created_at: now,
            updated_at: now,
            frame_seq: 0,
            frame_width: 0,
            frame_height: 0,
            frame_content_type: "image/jpeg".to_owned(),
            frame_bytes: Vec::new(),
            input_queue: std::collections::VecDeque::new(),
            tunnel_to_host: std::collections::VecDeque::new(),
            tunnel_to_viewer: std::collections::VecDeque::new(),
        },
    );
    (sup_tok, see_tok, auto_accepted)
}

fn handle_session_respond(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let sid = body.get_str("session_id").unwrap_or("").trim();
    let token = body
        .get_str("supportee_token")
        .or_else(|| body.get_str("token"))
        .unwrap_or("")
        .trim();
    let accept = body.get_bool("accept").unwrap_or(false);
    let now = now_unix_secs();

    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let new_state = {
        let mut h = hub.lock().unwrap();
        let Some(sess) = h.sessions.get_mut(sid) else {
            return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
        };
        if !nr_crypto::constant_time_eq(sess.supportee_token.as_bytes(), token.as_bytes()) {
            return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
        }
        sess.state = if accept { "active" } else { "rejected" }.to_owned();
        sess.updated_at = now;
        sess.state.clone()
    };

    let mut out = Json::obj();
    out.set("session_id", Json::from(sid));
    out.set("state", Json::from(new_state));
    HttpResponse::json(200, &out)
}

fn handle_session_status(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let sid = req.query_param("session_id").unwrap_or("");
    let token = req.query_param("token").unwrap_or("");
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let h = hub.lock().unwrap();
    let Some(sess) = h.sessions.get(sid) else {
        return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
    };
    let is_sup = nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes());
    let is_see = nr_crypto::constant_time_eq(sess.supportee_token.as_bytes(), token.as_bytes());
    if !is_sup && !is_see {
        return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
    }
    let mut out = Json::obj();
    out.set("session_id", Json::from(sid));
    out.set("state", Json::from(sess.state.clone()));
    out.set("protocol", Json::from(sess.protocol.clone()));
    if is_sup {
        out.set("target_ip", Json::from(sess.target_ip.clone()));
    }
    out.set("frame_seq", Json::from(sess.frame_seq));
    out.set("frame_width", Json::from(sess.frame_width));
    out.set("frame_height", Json::from(sess.frame_height));
    out.set("p2p_key", Json::from(sess.p2p_key_hex.clone()));
    out.set("stun_port", Json::from(nr_stun_port() as u32));
    out.set("supporter_mode", Json::from(sess.supporter_mode.clone()));
    out.set("supportee_mode", Json::from(sess.supportee_mode.clone()));
    out.set("supporter_rtt_ms", Json::from(sess.supporter_rtt_ms));
    out.set("supportee_rtt_ms", Json::from(sess.supportee_rtt_ms));
    HttpResponse::json(200, &out)
}

fn handle_session_end(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let sid = body.get_str("session_id").unwrap_or("").trim();
    let token = body.get_str("token").unwrap_or("").trim();
    let now = now_unix_secs();
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    {
        let mut h = hub.lock().unwrap();
        let Some(sess) = h.sessions.get_mut(sid) else {
            return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
        };
        let is_sup = nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes());
        let is_see = nr_crypto::constant_time_eq(sess.supportee_token.as_bytes(), token.as_bytes());
        if !is_sup && !is_see {
            return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
        }
        sess.state = "ended".to_owned();
        sess.updated_at = now;
        sess.frame_bytes.clear();
        sess.input_queue.clear();
        sess.tunnel_to_host.clear();
        sess.tunnel_to_viewer.clear();
    }
    let mut out = Json::obj();
    out.set("session_id", Json::from(sid));
    out.set("state", Json::from("ended"));
    HttpResponse::json(200, &out)
}

fn handle_session_frame_upload(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let sid = req.query_param("session_id").unwrap_or("");
    let token = req.query_param("token").unwrap_or("");
    let width: u32 = req.query_param("w").and_then(|v| v.parse().ok()).unwrap_or(0);
    let height: u32 = req.query_param("h").and_then(|v| v.parse().ok()).unwrap_or(0);
    let ctype = req
        .header("content-type")
        .unwrap_or("image/jpeg")
        .to_owned();
    if req.body.is_empty() || req.body.len() > 6 * 1024 * 1024 {
        return HttpResponse::error(400, "INVALID_FRAME", "اندازه فریم نامعتبر است.");
    }
    let now = now_unix_secs();
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let mut h = hub.lock().unwrap();
    let Some(sess) = h.sessions.get_mut(sid) else {
        return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
    };
    if !nr_crypto::constant_time_eq(sess.supportee_token.as_bytes(), token.as_bytes()) {
        return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
    }
    if sess.state != "active" {
        return HttpResponse::error(409, "SESSION_NOT_ACTIVE", "نشست فعال نیست.");
    }
    sess.frame_bytes = req.body.clone();
    sess.frame_content_type = ctype;
    sess.frame_width = width;
    sess.frame_height = height;
    sess.frame_seq = sess.frame_seq.saturating_add(1);
    sess.updated_at = now;
    let mut resp = HttpResponse::no_content();
    resp.headers.push(("X-NR-Quality".to_owned(), sess.quality.clone()));
    resp
}

fn handle_session_quality(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let sid = body.get_str("session_id").unwrap_or("").trim();
    let token = body.get_str("token").unwrap_or("").trim();
    let quality = body.get_str("quality").unwrap_or("").trim();
    if !matches!(quality, "speed_priority" | "balanced" | "quality_priority") {
        return HttpResponse::error(400, "INVALID_QUALITY", "اولویت نامعتبر است.");
    }
    let now = now_unix_secs();
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    {
        let mut h = hub.lock().unwrap();
        let Some(sess) = h.sessions.get_mut(sid) else {
            return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
        };
        if !nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes()) {
            return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
        }
        sess.quality = quality.to_owned();
        sess.updated_at = now;
    }
    let mut out = Json::obj();
    out.set("session_id", Json::from(sid));
    out.set("quality", Json::from(quality));
    HttpResponse::json(200, &out)
}

fn handle_session_protocol(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let sid = body.get_str("session_id").unwrap_or("").trim();
    let token = body.get_str("token").unwrap_or("").trim();
    let protocol = body.get_str("protocol").unwrap_or("").trim();
    if !matches!(protocol, "vnc_frame" | "video_stream" | "rdp") {
        return HttpResponse::error(400, "INVALID_PROTOCOL", "پروتکل نامعتبر است (video_stream، vnc_frame یا rdp).");
    }
    let now = now_unix_secs();
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    {
        let mut h = hub.lock().unwrap();
        let Some(sess) = h.sessions.get_mut(sid) else {
            return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
        };
        if !nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes()) {
            return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
        }
        sess.protocol = protocol.to_owned();
        sess.updated_at = now;
    }
    let mut out = Json::obj();
    out.set("session_id", Json::from(sid));
    out.set("protocol", Json::from(protocol));
    HttpResponse::json(200, &out)
}

fn handle_session_frame_download(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let sid = req.query_param("session_id").unwrap_or("");
    let token = req.query_param("token").unwrap_or("");
    let after_seq: u64 = req
        .query_param("after_seq")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let wait_ms: u64 = req
        .query_param("wait_ms")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(1200);
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);

    loop {
        let now = now_unix_secs();
        {
            let mut h = hub.lock().unwrap();
            let Some(sess) = h.sessions.get_mut(sid) else {
                return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
            };
            if !nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes()) {
                return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
            }
            sess.updated_at = now;
            if !sess.frame_bytes.is_empty() && sess.frame_seq > after_seq {
                let mut resp = HttpResponse::new(
                    200,
                    "OK",
                    &sess.frame_content_type.clone(),
                    sess.frame_bytes.clone(),
                );
                resp.headers.push(("Cache-Control".to_owned(), "no-store".to_owned()));
                resp.headers.push(("X-NR-State".to_owned(), sess.state.clone()));
                resp.headers.push(("X-NR-Frame-Seq".to_owned(), sess.frame_seq.to_string()));
                resp.headers.push(("X-NR-Width".to_owned(), sess.frame_width.to_string()));
                resp.headers.push(("X-NR-Height".to_owned(), sess.frame_height.to_string()));
                resp.headers.push(("X-NR-Quality".to_owned(), sess.quality.clone()));
                return resp;
            }
            if sess.state != "active" || std::time::Instant::now() >= deadline {
                let mut resp = HttpResponse::no_content();
                resp.headers.push(("X-NR-State".to_owned(), sess.state.clone()));
                resp.headers.push(("X-NR-Frame-Seq".to_owned(), sess.frame_seq.to_string()));
                resp.headers.push(("X-NR-Quality".to_owned(), sess.quality.clone()));
                return resp;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

fn handle_session_input_push(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let sid = body.get_str("session_id").unwrap_or("").trim();
    let token = body.get_str("token").unwrap_or("").trim();
    let now = now_unix_secs();
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let mut h = hub.lock().unwrap();
    let Some(sess) = h.sessions.get_mut(sid) else {
        return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
    };
    if !nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes()) {
        return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
    }
    if sess.state != "active" {
        return HttpResponse::error(409, "SESSION_NOT_ACTIVE", "نشست فعال نیست.");
    }
    sess.updated_at = now;
    if let Some(events) = body.get("events").and_then(Json::as_array) {
        for ev in events.iter().take(50) {
            if sess.input_queue.len() >= 200 {
                sess.input_queue.pop_front();
            }
            sess.input_queue.push_back(ev.clone());
        }
    }
    HttpResponse::no_content()
}

fn handle_session_input_pop(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let sid = req.query_param("session_id").unwrap_or("");
    let token = req.query_param("token").unwrap_or("");
    let now = now_unix_secs();
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let (state, quality, protocol, events) = {
        let mut h = hub.lock().unwrap();
        let Some(sess) = h.sessions.get_mut(sid) else {
            return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
        };
        if !nr_crypto::constant_time_eq(sess.supportee_token.as_bytes(), token.as_bytes()) {
            return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
        }
        sess.updated_at = now;
        let drained: Vec<Json> = sess.input_queue.drain(..).collect();
        (sess.state.clone(), sess.quality.clone(), sess.protocol.clone(), drained)
    };
    let mut out = Json::obj();
    out.set("state", Json::from(state));
    out.set("quality", Json::from(quality));
    out.set("protocol", Json::from(protocol));
    out.set("events", Json::Array(events));
    HttpResponse::json(200, &out)
}

fn nr_stun_port() -> u16 {
    std::env::var("NR_STUN_BIND")
        .ok()
        .and_then(|s| s.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()))
        .unwrap_or(21116)
}

fn sanitize_p2p_mode(raw: &str) -> String {
    match raw.trim() {
        "direct_lan" | "direct_udp" | "relay_fallback" | "p2p_probing" => raw.trim().to_owned(),
        _ => "p2p_probing".to_owned(),
    }
}

fn build_p2p_signal_json(sess: &crate::store::LiveSession, is_sup: bool) -> Json {
    let peer_cands = if is_sup {
        &sess.supportee_candidates
    } else {
        &sess.supporter_candidates
    };
    let (peer_mode, peer_rtt) = if is_sup {
        (&sess.supportee_mode, sess.supportee_rtt_ms)
    } else {
        (&sess.supporter_mode, sess.supporter_rtt_ms)
    };
    let mut out = Json::obj();
    out.set("session_id", Json::from(sess.session_id.clone()));
    out.set("state", Json::from(sess.state.clone()));
    out.set("protocol", Json::from(sess.protocol.clone()));
    out.set("p2p_key", Json::from(sess.p2p_key_hex.clone()));
    out.set("stun_port", Json::from(nr_stun_port() as u32));
    out.set(
        "peer_candidates",
        Json::Array(peer_cands.iter().cloned().map(Json::from).collect()),
    );
    out.set("peer_mode", Json::from(peer_mode.clone()));
    out.set("peer_rtt_ms", Json::from(peer_rtt));
    out
}

fn handle_session_p2p_signal_post(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let sid = body.get_str("session_id").unwrap_or("").trim();
    let token = body.get_str("token").unwrap_or("").trim();
    let now = now_unix_secs();
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let mut h = hub.lock().unwrap();
    let Some(sess) = h.sessions.get_mut(sid) else {
        return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
    };
    let is_sup = nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes());
    let is_see = nr_crypto::constant_time_eq(sess.supportee_token.as_bytes(), token.as_bytes());
    if !is_sup && !is_see {
        return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
    }
    sess.updated_at = now;

    if let Some(arr) = body.get("candidates").and_then(Json::as_array) {
        let mut valid: Vec<String> = Vec::new();
        for item in arr.iter().take(16) {
            if let Some(cand) = item.as_str() {
                let trimmed = cand.trim();
                if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
                    let s = addr.to_string();
                    if !valid.contains(&s) && !addr.ip().is_unspecified() && addr.port() > 0 {
                        valid.push(s);
                    }
                }
            }
        }
        if !valid.is_empty() {
            if is_sup {
                sess.supporter_candidates = valid;
            } else {
                sess.supportee_candidates = valid;
            }
        }
    }
    if let Some(m) = body.get_str("mode") {
        let mode = sanitize_p2p_mode(m);
        if is_sup {
            sess.supporter_mode = mode;
        } else {
            sess.supportee_mode = mode;
        }
    }
    if let Some(rtt) = body.get_u32("rtt_ms") {
        if is_sup {
            sess.supporter_rtt_ms = rtt;
        } else {
            sess.supportee_rtt_ms = rtt;
        }
    }
    let out = build_p2p_signal_json(sess, is_sup);
    HttpResponse::json(200, &out)
}

fn handle_session_p2p_signal_get(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let sid = req.query_param("session_id").unwrap_or("");
    let token = req.query_param("token").unwrap_or("");
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let h = hub.lock().unwrap();
    let Some(sess) = h.sessions.get(sid) else {
        return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
    };
    let is_sup = nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes());
    let is_see = nr_crypto::constant_time_eq(sess.supportee_token.as_bytes(), token.as_bytes());
    if !is_sup && !is_see {
        return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
    }
    let out = build_p2p_signal_json(sess, is_sup);
    HttpResponse::json(200, &out)
}

/// Pushes ordered, E2EE-encrypted TCP tunnel packets (used for zero-config NAT-safe RDP).
fn handle_session_tunnel_push(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let sid = body.get_str("session_id").unwrap_or("").trim();
    let token = body.get_str("token").unwrap_or("").trim();
    let now = now_unix_secs();
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let mut h = hub.lock().unwrap();
    let Some(sess) = h.sessions.get_mut(sid) else {
        return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
    };
    let is_sup = nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes());
    let is_see = nr_crypto::constant_time_eq(sess.supportee_token.as_bytes(), token.as_bytes());
    if !is_sup && !is_see {
        return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
    }
    if sess.state != "active" {
        return HttpResponse::error(409, "SESSION_NOT_ACTIVE", "نشست فعال نیست.");
    }
    sess.updated_at = now;
    let queue = if is_sup {
        &mut sess.tunnel_to_host
    } else {
        &mut sess.tunnel_to_viewer
    };
    if let Some(packets) = body.get("packets").and_then(Json::as_array) {
        for pkt in packets.iter().take(64) {
            if queue.len() >= 1024 {
                queue.pop_front();
            }
            queue.push_back(pkt.clone());
        }
    }
    HttpResponse::no_content()
}

/// Long-polls incoming E2EE-encrypted TCP tunnel packets for the caller.
fn handle_session_tunnel_pop(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let sid = req.query_param("session_id").unwrap_or("");
    let token = req.query_param("token").unwrap_or("");
    let wait_ms: u64 = req
        .query_param("wait_ms")
        .and_then(|v| v.parse().ok())
        .unwrap_or(150)
        .min(600);
    let hub = std::sync::Arc::clone(&store.lock().unwrap().hub);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
    loop {
        let now = now_unix_secs();
        {
            let mut h = hub.lock().unwrap();
            let Some(sess) = h.sessions.get_mut(sid) else {
                return HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.");
            };
            let is_sup = nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes());
            let is_see = nr_crypto::constant_time_eq(sess.supportee_token.as_bytes(), token.as_bytes());
            if !is_sup && !is_see {
                return HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.");
            }
            sess.updated_at = now;
            let queue = if is_sup {
                &mut sess.tunnel_to_viewer
            } else {
                &mut sess.tunnel_to_host
            };
            if !queue.is_empty() || sess.state != "active" || std::time::Instant::now() >= deadline {
                let mut drained = Vec::new();
                while drained.len() < 64 {
                    if let Some(p) = queue.pop_front() {
                        drained.push(p);
                    } else {
                        break;
                    }
                }
                let mut out = Json::obj();
                out.set("state", Json::from(sess.state.clone()));
                out.set("protocol", Json::from(sess.protocol.clone()));
                out.set("packets", Json::Array(drained));
                return HttpResponse::json(200, &out);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(12));
    }
}

fn handle_terminate_session(store: &SharedStore, id: &str, actor_id: &str, role: &str, ip: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller" | "admin") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let mut s = store.lock().unwrap();
    let now = now_unix_secs();
    let mut updated = None;
    for sess in s.array_mut("remote_sessions") {
        if sess.get_str("id") == Some(id) {
            sess.set("result", Json::from("policy_terminated"));
            sess.set("ended_at", Json::from(now));
            updated = Some(sess.clone());
            break;
        }
    }
    if let Some(sess) = updated {
        s.audit(Some(actor_id), role, "session.terminated", id, ip, Json::obj());
        let _ = s.save();
        return HttpResponse::json(202, &sess);
    }
    HttpResponse::error(404, "NOT_FOUND", "نشست یافت نشد.")
}

fn handle_relay_heartbeat(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let node_code = body.get_str("node_code").unwrap_or("").trim();
    if node_code.is_empty() {
        return HttpResponse::error(400, "MISSING_NODE_CODE", "node_code الزامی است.");
    }
    let mut s = store.lock().unwrap();
    let now = now_unix_secs();
    let sig = req.header("x-nr-relay-sig").unwrap_or("");
    let expected = hex_encode(&nr_crypto::hmac::hmac_sha256(&s.ticket_secret, req.body_str().as_bytes()));
    if !nr_crypto::constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
        return HttpResponse::error(401, "INVALID_RELAY_SIG", "امضای Relay نامعتبر است.");
    }
    let mut found = false;
    for r in s.array_mut("relays") {
        if r.get_str("node_code") == Some(node_code) {
            r.set("region", Json::from(body.get_str("region").unwrap_or("default")));
            r.set("active_sessions", Json::from(body.get_u32("active_sessions").unwrap_or(0)));
            r.set("bytes_forwarded", Json::from(body.get_u64("bytes_forwarded").unwrap_or(0)));
            r.set("status", Json::from("online"));
            r.set("last_heartbeat_at", Json::from(now));
            found = true;
            break;
        }
    }
    if !found {
        let mut r = Json::obj();
        r.set("node_code", Json::from(node_code));
        r.set("region", Json::from(body.get_str("region").unwrap_or("default")));
        r.set("active_sessions", Json::from(body.get_u32("active_sessions").unwrap_or(0)));
        r.set("bytes_forwarded", Json::from(body.get_u64("bytes_forwarded").unwrap_or(0)));
        r.set("status", Json::from("online"));
        r.set("last_heartbeat_at", Json::from(now));
        s.push("relays", r);
    }
    let _ = s.save();
    let mut out = Json::obj();
    out.set("ok", Json::from(true));
    HttpResponse::json(200, &out)
}

fn handle_list_relays(store: &SharedStore, role: &str) -> HttpResponse {
    if !matches!(role, "root_admin" | "reseller") {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "دسترسی مجاز نیست.");
    }
    let s = store.lock().unwrap();
    let mut out = Json::obj();
    out.set("items", Json::Array(s.array("relays").to_vec()));
    HttpResponse::json(200, &out)
}

fn handle_list_audit_logs(store: &SharedStore, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد به لاگ ممیزی دسترسی دارد.");
    }
    let s = store.lock().unwrap();
    let items: Vec<Json> = s.array("audit_logs").iter().rev().take(200).cloned().collect();
    let mut out = Json::obj();
    out.set("items", Json::Array(items));
    HttpResponse::json(200, &out)
}

fn handle_list_bans(store: &SharedStore, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد به لیست IPهای مسدود دسترسی دارد.");
    }
    let now = now_unix_secs();
    let s = store.lock().unwrap();
    let items = s.list_active_bans(now);
    let mut out = Json::obj();
    out.set("items", Json::Array(items));
    out.set("server_time", Json::from(now));
    HttpResponse::json(200, &out)
}

fn handle_unban(store: &SharedStore, req: &HttpRequest, actor_id: &str, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز به رفع بن است.");
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let target = if body.get_bool("all").unwrap_or(false) {
        "all".to_owned()
    } else {
        body.get_str("target")
            .or_else(|| body.get_str("id"))
            .or_else(|| body.get_str("ip"))
            .or_else(|| body.get_str("identifier"))
            .or_else(|| body.get_str("email"))
            .unwrap_or("")
            .trim()
            .to_owned()
    };
    if target.is_empty() {
        return HttpResponse::error(400, "VALIDATION_ERROR", "مقدار ip، id، ایمیل یا all را مشخص کنید.");
    }
    let mut s = store.lock().unwrap();
    let released = s.unban_target(&target);
    let ip = client_ip(req);
    s.audit(Some(actor_id), role, "security.unbanned", &target, &ip, Json::obj());
    let _ = s.save();
    let mut out = Json::obj();
    out.set("released_count", Json::from(released as u64));
    out.set("target", Json::from(target));
    HttpResponse::json(200, &out)
}

fn handle_get_settings(store: &SharedStore, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز است.");
    }
    let s = store.lock().unwrap();
    HttpResponse::json(200, s.data.get("settings").unwrap_or(&Json::Null))
}

fn handle_put_settings(store: &SharedStore, req: &HttpRequest, actor_id: &str, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز است.");
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let mut s = store.lock().unwrap();
    if let Some(settings) = s.data.get("settings").cloned() {
        let mut updated = settings;
        for (k, v) in body.as_object().into_iter().flat_map(|m| m.iter()) {
            updated.set(k, v.clone());
        }
        s.data.set("settings", updated.clone());
        s.audit(Some(actor_id), role, "settings.updated", "system", &req.remote_ip, Json::obj());
        let _ = s.save();
        return HttpResponse::json(200, &updated);
    }
    HttpResponse::error(500, "INTERNAL", "تنظیمات یافت نشد.")
}

fn handle_list_releases(store: &SharedStore, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز است.");
    }
    let s = store.lock().unwrap();
    let mut out = Json::obj();
    out.set("items", Json::Array(s.array("releases").to_vec()));
    HttpResponse::json(200, &out)
}

fn handle_publish_release(store: &SharedStore, req: &HttpRequest, actor_id: &str, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز است.");
    }
    let body = match parse_body(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let platform = body.get_str("platform").unwrap_or("windows-x64");
    let target_kind = body.get_str("target").unwrap_or("client"); // client | server
    let channel = body.get_str("channel").unwrap_or("stable");
    let version = body.get_str("version").unwrap_or("").trim();
    let filename = body.get_str("filename").unwrap_or("").trim();
    let sha256_hex_in = body.get_str("sha256").unwrap_or("").trim();
    let download_url = body.get_str("download_url").unwrap_or("").trim();
    if version.is_empty() || (filename.is_empty() && download_url.is_empty()) {
        return HttpResponse::error(400, "VALIDATION_ERROR", "version و filename/download_url الزامی هستند.");
    }

    let mut s = store.lock().unwrap();
    let url = if !download_url.is_empty() {
        download_url.to_owned()
    } else {
        format!("/api/v1/updates/download/{filename}")
    };
    let sig_payload = format!("{target_kind}|{platform}|{channel}|{version}|{sha256_hex_in}|{url}");
    let sig = hex_encode(&nr_crypto::hmac::hmac_sha256(&s.ticket_secret, sig_payload.as_bytes()));

    let mut rel = Json::obj();
    rel.set("id", Json::from(random_uuid_v4()));
    rel.set("target", Json::from(target_kind));
    rel.set("platform", Json::from(platform));
    rel.set("channel", Json::from(channel));
    rel.set("version", Json::from(version));
    rel.set("filename", Json::from(filename));
    rel.set("download_url", Json::from(url));
    rel.set("sha256", Json::from(sha256_hex_in));
    rel.set("signature", Json::from(sig));
    rel.set("is_mandatory", Json::from(body.get_bool("is_mandatory").unwrap_or(false)));
    rel.set("notes", Json::from(body.get_str("notes").unwrap_or("")));
    rel.set("published_at", Json::from(now_unix_secs()));
    s.push("releases", rel.clone());
    if body.get_bool("set_as_min_supported").unwrap_or(false) && platform == "windows-x64" {
        if let Some(mut st) = s.data.get("settings").cloned() {
            st.set("min_supported_version_windows", Json::from(version));
            s.data.set("settings", st);
        }
    }
    s.audit(Some(actor_id), role, "release.published", version, &req.remote_ip, Json::obj());
    let _ = s.save();
    HttpResponse::json(201, &rel)
}

fn handle_update_check(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let platform = req.query_param("platform").unwrap_or("windows-x64");
    let target = req.query_param("target").unwrap_or("client");
    let channel = req.query_param("channel").unwrap_or("stable");
    let current = req.query_param("current_version").unwrap_or("0.1.0");

    let s = store.lock().unwrap();
    let min_supported = s
        .data
        .get("settings")
        .and_then(|st| st.get_str("min_supported_version_windows"))
        .unwrap_or("0.1.0")
        .to_owned();

    let latest = s
        .array("releases")
        .iter()
        .filter(|r| {
            r.get_str("target") == Some(target)
                && r.get_str("platform") == Some(platform)
                && r.get_str("channel") == Some(channel)
        })
        .max_by(|a, b| {
            let va = nr_core::parse_semver(a.get_str("version").unwrap_or("0.0.0"));
            let vb = nr_core::parse_semver(b.get_str("version").unwrap_or("0.0.0"));
            va.cmp(&vb)
        });

    let mut out = Json::obj();
    out.set("current_version", Json::from(current));
    out.set("min_supported_version", Json::from(min_supported.clone()));
    out.set("force_upgrade", Json::from(is_version_older(current, &min_supported)));

    if let Some(rel) = latest {
        let latest_ver = rel.get_str("version").unwrap_or("0.1.0");
        out.set("update_available", Json::from(is_version_older(current, latest_ver)));
        out.set("latest", rel.clone());
    } else {
        out.set("update_available", Json::from(false));
        out.set("latest", Json::Null);
    }
    HttpResponse::json(200, &out)
}

const DEFAULT_UPDATE_REPO: &str = "toofanusir-svg/NR";
const DEFAULT_UPDATE_BRANCH: &str = "main";

fn current_build_commit(store: &Store) -> String {
    let baked = env!("NR_BUILD_COMMIT").trim();
    if !baked.is_empty() && baked != "unknown" {
        return baked.to_owned();
    }
    if let Some(dir) = store.path.parent() {
        let marker = dir.join(".installed_commit");
        if let Ok(raw) = fs::read_to_string(marker) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.chars().take(7).collect();
            }
        }
    }
    "unknown".to_owned()
}

fn data_dir_of(store: &Store) -> std::path::PathBuf {
    store
        .path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

fn updater_enabled(store: &Store) -> bool {
    data_dir_of(store).join(".updater_installed").exists()
}

fn is_valid_github_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    let ok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    owner.chars().all(ok) && name.chars().all(ok)
}

fn is_valid_git_branch(branch: &str) -> bool {
    !branch.is_empty()
        && !branch.contains("..")
        && branch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

fn commits_match(current: &str, remote: &str) -> bool {
    let c = current.trim().to_ascii_lowercase();
    let r = remote.trim().to_ascii_lowercase();
    if c.is_empty() || r.is_empty() || c == "unknown" || r == "unknown" {
        return false;
    }
    let min_len = c.len().min(r.len());
    min_len >= 7 && c[..min_len] == r[..min_len]
}

fn fetch_https_json(url: &str, bearer_token: Option<&str>) -> Result<(u16, String), String> {
    let ua = format!("nr-server/{}", env!("CARGO_PKG_VERSION"));
    let mut cmd = std::process::Command::new("curl");
    cmd.args([
        "-sS",
        "-L",
        "--max-time",
        "10",
        "-H",
        &format!("User-Agent: {ua}"),
        "-H",
        "Accept: application/vnd.github+json",
    ]);
    if let Some(tok) = bearer_token {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            cmd.args(["-H", &format!("Authorization: Bearer {trimmed}")]);
        }
    }
    cmd.args(["-w", "\n%{http_code}", url]);

    let output = cmd
        .output()
        .map_err(|e| format!("اجرای curl ناموفق بود: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            "اتصال به سرور آپدیت ناموفق بود.".to_owned()
        } else {
            format!("خطای اتصال به سرور آپدیت: {err}")
        });
    }
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let (body, code_str) = match text.rsplit_once('\n') {
        Some((b, c)) => (b, c.trim()),
        None => ("", text.trim()),
    };
    let status: u16 = code_str
        .parse()
        .map_err(|_| "پاسخ نامعتبر از سرور آپدیت دریافت شد.".to_owned())?;
    Ok((status, body.to_owned()))
}

fn handle_server_update_check(store: &SharedStore, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز است.");
    }

    let current_ver = env!("CARGO_PKG_VERSION").to_owned();
    let (current_commit, is_updater_on, local_latest) = {
        let s = store.lock().unwrap();
        let latest = s
            .array("releases")
            .iter()
            .filter(|r| {
                r.get_str("target") == Some("server")
                    && r.get_str("platform") == Some("linux-x64")
                    && r.get_str("channel") == Some("stable")
            })
            .max_by(|a, b| {
                let va = nr_core::parse_semver(a.get_str("version").unwrap_or("0.0.0"));
                let vb = nr_core::parse_semver(b.get_str("version").unwrap_or("0.0.0"));
                va.cmp(&vb)
            })
            .cloned();
        (current_build_commit(&s), updater_enabled(&s), latest)
    };

    let repo = std::env::var("NR_UPDATE_REPO")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_UPDATE_REPO.to_owned());
    let branch = std::env::var("NR_UPDATE_BRANCH")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_UPDATE_BRANCH.to_owned());
    let gh_token = std::env::var("NR_GITHUB_TOKEN").ok();
    let custom_url = std::env::var("NR_UPDATE_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let mut update_available = false;
    let mut source = "none";
    let mut latest = Json::Null;
    let mut check_errors: Vec<String> = Vec::new();
    let mut remote_checked = false;

    if let Some(url) = custom_url {
        match fetch_https_json(&url, gh_token.as_deref()) {
            Ok((200, body)) => match json::parse(&body) {
                Ok(manifest) => {
                    remote_checked = true;
                    let rver = manifest.get_str("version").unwrap_or("").trim().to_owned();
                    let rcommit = manifest.get_str("commit").unwrap_or("").trim().to_owned();
                    let ver_newer = !rver.is_empty() && is_version_older(&current_ver, &rver);
                    let commit_newer = !rcommit.is_empty()
                        && current_commit != "unknown"
                        && !commits_match(&current_commit, &rcommit);
                    if ver_newer || commit_newer {
                        update_available = true;
                        source = "custom_manifest";
                    }
                    let mut info = Json::obj();
                    info.set("version", Json::from(if rver.is_empty() { current_ver.clone() } else { rver }));
                    info.set("commit", Json::from(rcommit.chars().take(7).collect::<String>()));
                    info.set("download_url", Json::from(manifest.get_str("download_url").unwrap_or("")));
                    info.set("notes", Json::from(manifest.get_str("notes").unwrap_or("")));
                    latest = info;
                }
                Err(_) => check_errors.push("پاسخ JSON نامعتبر از NR_UPDATE_URL.".to_owned()),
            },
            Ok((code, _)) => check_errors.push(format!("خطای HTTP {code} از NR_UPDATE_URL.")),
            Err(e) => check_errors.push(e),
        }
    } else if !is_valid_github_repo(&repo) || !is_valid_git_branch(&branch) {
        check_errors.push("مقدار NR_UPDATE_REPO یا NR_UPDATE_BRANCH نامعتبر است.".to_owned());
    } else {
        // 1) Check GitHub Releases (404 simply means no published release tag yet)
        let rel_url = format!("https://api.github.com/repos/{repo}/releases/latest");
        match fetch_https_json(&rel_url, gh_token.as_deref()) {
            Ok((200, body)) => {
                if let Ok(rel) = json::parse(&body) {
                    remote_checked = true;
                    let tag = rel.get_str("tag_name").unwrap_or("").trim();
                    let clean_ver = tag.trim_start_matches('v').trim_start_matches('V');
                    if !clean_ver.is_empty() && is_version_older(&current_ver, clean_ver) {
                        update_available = true;
                        source = "github_release";
                        let mut info = Json::obj();
                        info.set("version", Json::from(clean_ver));
                        info.set("tag", Json::from(tag));
                        info.set("url", Json::from(rel.get_str("html_url").unwrap_or("")));
                        info.set("notes", Json::from(rel.get_str("name").unwrap_or("")));
                        latest = info;
                    }
                }
            }
            Ok((404, _)) => {
                // No GitHub release published yet — fall through to branch commit check.
            }
            Ok((code, _)) => {
                check_errors.push(format!("بررسی GitHub Release با کد HTTP {code} ناموفق بود."));
            }
            Err(e) => check_errors.push(e),
        }

        // 2) Check latest commit on the configured branch
        if !update_available {
            let commit_url = format!("https://api.github.com/repos/{repo}/commits/{branch}");
            match fetch_https_json(&commit_url, gh_token.as_deref()) {
                Ok((200, body)) => match json::parse(&body) {
                    Ok(obj) => {
                        remote_checked = true;
                        let full_sha = obj.get_str("sha").unwrap_or("").trim();
                        let short_sha: String = full_sha.chars().take(7).collect();
                        let msg = obj
                            .get("commit")
                            .and_then(|c| c.get_str("message"))
                            .unwrap_or("")
                            .lines()
                            .next()
                            .unwrap_or("")
                            .to_owned();
                        let date = obj
                            .get("commit")
                            .and_then(|c| c.get("committer"))
                            .and_then(|cm| cm.get_str("date"))
                            .unwrap_or("")
                            .to_owned();
                        let html_url = obj.get_str("html_url").unwrap_or("").to_owned();
                        let is_newer = !short_sha.is_empty()
                            && !commits_match(&current_commit, full_sha);
                        if is_newer {
                            update_available = true;
                            source = "github_commit";
                        }
                        let mut info = Json::obj();
                        info.set("version", Json::from(current_ver.clone()));
                        info.set("commit", Json::from(short_sha));
                        info.set("full_commit", Json::from(full_sha));
                        info.set("message", Json::from(msg));
                        info.set("published_at", Json::from(date));
                        info.set("url", Json::from(html_url));
                        latest = info;
                    }
                    Err(_) => check_errors.push("پاسخ JSON نامعتبر از GitHub Commits.".to_owned()),
                },
                Ok((code, _)) => {
                    check_errors.push(format!("بررسی آخرین کامیت GitHub با کد HTTP {code} ناموفق بود."));
                }
                Err(e) => {
                    if !check_errors.iter().any(|x| x == &e) {
                        check_errors.push(e);
                    }
                }
            }
        }
    }

    // 3) Fallback to local registry release if no remote update was found
    if !update_available {
        if let Some(rel) = local_latest {
            let lver = rel.get_str("version").unwrap_or("0.1.0");
            if is_version_older(&current_ver, lver) {
                update_available = true;
                source = "local_registry";
                latest = rel;
            }
        }
    }

    let mut out = Json::obj();
    out.set("current_version", Json::from(current_ver));
    out.set("current_commit", Json::from(current_commit));
    out.set("repo", Json::from(repo));
    out.set("branch", Json::from(branch));
    out.set("remote_checked", Json::from(remote_checked));
    out.set("update_available", Json::from(update_available));
    out.set("source", Json::from(source));
    out.set("latest", latest);
    out.set("updater_enabled", Json::from(is_updater_on));
    out.set("apply_supported", Json::from(is_updater_on && update_available));
    out.set(
        "update_command",
        Json::from("sudo bash /opt/nr/bin/update-server.sh --from-git"),
    );
    if !remote_checked && !check_errors.is_empty() {
        out.set("check_error", Json::from(check_errors.join(" | ")));
    } else if !check_errors.is_empty() {
        out.set("check_warning", Json::from(check_errors.join(" | ")));
    }
    HttpResponse::json(200, &out)
}

fn handle_server_update_apply(
    store: &SharedStore,
    req: &HttpRequest,
    actor_id: &str,
    role: &str,
) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز است.");
    }
    let body = parse_body(req).unwrap_or_else(|_| Json::obj());
    let target_commit = body.get_str("commit").unwrap_or("").trim();
    let target_version = body.get_str("version").unwrap_or("").trim();

    let (data_dir, is_on) = {
        let s = store.lock().unwrap();
        (data_dir_of(&s), updater_enabled(&s))
    };
    if !is_on {
        return HttpResponse::error(
            409,
            "UPDATER_NOT_ENABLED",
            "آپدیت خودکار یک‌کلیکه هنوز روی این سرور فعال نشده است. یک‌بار روی سرور دستور sudo bash /opt/nr/bin/update-server.sh --from-git را اجرا کنید تا آپدیت فعال شود.",
        );
    }

    let status_path = data_dir.join("update-status.json");
    let now = now_unix_secs();
    if let Ok(raw) = fs::read_to_string(&status_path) {
        if let Ok(st) = json::parse(&raw) {
            let state = st.get_str("state").unwrap_or("");
            let updated_at = st.get_u64("updated_at").unwrap_or(0);
            if matches!(state, "queued" | "updating") && now.saturating_sub(updated_at) < 900 {
                return HttpResponse::error(
                    409,
                    "UPDATE_IN_PROGRESS",
                    "یک عملیات آپدیت هم‌اکنون در حال اجرا است.",
                );
            }
        }
    }

    let mut status = Json::obj();
    status.set("state", Json::from("queued"));
    status.set("message", Json::from("درخواست آپدیت ثبت شد و در حال شروع است..."));
    status.set("target_commit", Json::from(target_commit));
    status.set("target_version", Json::from(target_version));
    status.set("updated_at", Json::from(now));

    let status_tmp = data_dir.join("update-status.json.tmp");
    if fs::write(&status_tmp, status.to_pretty_string().as_bytes()).is_ok() {
        let _ = fs::rename(&status_tmp, &status_path);
    }

    let mut trigger = Json::obj();
    trigger.set("requested_by", Json::from(actor_id));
    trigger.set("requested_at", Json::from(now));
    trigger.set("target_commit", Json::from(target_commit));
    trigger.set("target_version", Json::from(target_version));
    let req_tmp = data_dir.join("update-request.json.tmp");
    let req_path = data_dir.join("update-request.json");
    if let Err(e) = fs::write(&req_tmp, trigger.to_pretty_string().as_bytes())
        .and_then(|_| fs::rename(&req_tmp, &req_path))
    {
        return HttpResponse::error(500, "TRIGGER_FAILED", &format!("ثبت درخواست آپدیت ناموفق بود: {e}"));
    }

    {
        let mut s = store.lock().unwrap();
        s.audit(
            Some(actor_id),
            role,
            "server.update_requested",
            if target_commit.is_empty() { target_version } else { target_commit },
            &req.remote_ip,
            Json::obj(),
        );
        let _ = s.save();
    }

    HttpResponse::json(202, &status)
}

fn handle_server_update_status(store: &SharedStore, role: &str) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز است.");
    }
    let (data_dir, current_commit, is_on) = {
        let s = store.lock().unwrap();
        (data_dir_of(&s), current_build_commit(&s), updater_enabled(&s))
    };
    let status_path = data_dir.join("update-status.json");
    let mut out = fs::read_to_string(&status_path)
        .ok()
        .and_then(|raw| json::parse(&raw).ok())
        .unwrap_or_else(|| {
            let mut o = Json::obj();
            o.set("state", Json::from("idle"));
            o.set("message", Json::from(""));
            o
        });
    out.set("current_version", Json::from(env!("CARGO_PKG_VERSION")));
    out.set("current_commit", Json::from(current_commit));
    out.set("updater_enabled", Json::from(is_on));
    HttpResponse::json(200, &out)
}

fn is_safe_release_filename(filename: &str) -> bool {
    if filename.is_empty()
        || filename.len() > 128
        || filename.contains("..")
        || filename.contains('/')
        || filename.contains('\\')
    {
        return false;
    }
    let chars_ok = filename
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    let lower = filename.to_ascii_lowercase();
    let ext_ok = lower.ends_with(".exe")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".zip")
        || lower.ends_with(".msi");
    chars_ok && ext_ok
}

fn find_client_installer(store: &Store, mode: &str) -> Option<(String, std::path::PathBuf, u64)> {
    let prefix = if mode == "admin" {
        "nr-admin-setup-"
    } else {
        "nr-user-setup-"
    };
    let mut dirs = vec![store.releases_dir.clone()];
    if let Ok(repo_dir) = std::env::var("NR_REPO_DIR") {
        let t = repo_dir.trim();
        if !t.is_empty() {
            dirs.push(std::path::PathBuf::from(t).join("dist"));
        }
    }
    dirs.push(std::path::PathBuf::from("dist"));

    let mut matches: Vec<(String, std::path::PathBuf, u64)> = Vec::new();
    for dir in dirs {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if lower.starts_with(prefix) && lower.ends_with(".exe") {
                if let Ok(meta) = entry.metadata() {
                    matches.push((name.to_owned(), path, meta.len()));
                }
            }
        }
    }
    matches.sort_by(|a, b| b.0.cmp(&a.0));
    matches.into_iter().next()
}

fn handle_list_app_downloads(store: &SharedStore, req: &HttpRequest) -> HttpResponse {
    let s = store.lock().unwrap();
    let can_admin = req
        .bearer_token()
        .and_then(|tok| s.verify_access_token(tok))
        .map(|(_, role)| matches!(role.as_str(), "root_admin" | "reseller" | "admin"))
        .unwrap_or(false);

    let mut apps = Vec::new();
    let mut user_item = Json::obj();
    user_item.set("mode", Json::from("user"));
    user_item.set("label", Json::from("اپ کاربر (Windows)"));
    user_item.set("download_url", Json::from("/api/v1/downloads/client/user"));
    user_item.set("requires_auth", Json::from(false));
    if let Some((name, _path, size)) = find_client_installer(&s, "user") {
        user_item.set("available", Json::from(true));
        user_item.set("filename", Json::from(name));
        user_item.set("size_bytes", Json::from(size));
    } else {
        user_item.set("available", Json::from(false));
        user_item.set("filename", Json::from(""));
        user_item.set("size_bytes", Json::from(0u64));
    }
    apps.push(user_item);

    if can_admin {
        let mut admin_item = Json::obj();
        admin_item.set("mode", Json::from("admin"));
        admin_item.set("label", Json::from("اپ مدیر (Windows)"));
        admin_item.set("download_url", Json::from("/api/v1/downloads/client/admin"));
        admin_item.set("requires_auth", Json::from(true));
        if let Some((name, _path, size)) = find_client_installer(&s, "admin") {
            admin_item.set("available", Json::from(true));
            admin_item.set("filename", Json::from(name));
            admin_item.set("size_bytes", Json::from(size));
        } else {
            admin_item.set("available", Json::from(false));
            admin_item.set("filename", Json::from(""));
            admin_item.set("size_bytes", Json::from(0u64));
        }
        apps.push(admin_item);
    }

    let mut out = Json::obj();
    out.set("apps", Json::Array(apps));
    HttpResponse::json(200, &out)
}

fn handle_download_client_app(store: &SharedStore, mode: &str) -> HttpResponse {
    let found = {
        let s = store.lock().unwrap();
        find_client_installer(&s, mode)
    };
    let Some((filename, path, _size)) = found else {
        let hint = if mode == "admin" {
            "فایل نصاب مدیر (NR-Admin-Setup-*.exe) هنوز روی سرور آپلود نشده است."
        } else {
            "فایل نصاب کاربر (NR-User-Setup-*.exe) هنوز روی سرور آپلود نشده است."
        };
        return HttpResponse::error(404, "APP_NOT_UPLOADED", hint);
    };
    match fs::read(&path) {
        Ok(bytes) => {
            let mut resp = HttpResponse::binary(&filename, bytes.clone());
            resp.headers.push(("X-NR-SHA256".to_owned(), sha256_hex(&bytes)));
            resp.headers.push(("Cache-Control".to_owned(), "no-store".to_owned()));
            resp
        }
        Err(_) => HttpResponse::error(500, "READ_ERROR", "خطا در خواندن فایل نصاب."),
    }
}

fn handle_upload_release_file(
    store: &SharedStore,
    req: &HttpRequest,
    actor_id: &str,
    role: &str,
) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز به آپلود فایل است.");
    }
    let filename = req.query_param("filename").unwrap_or("").trim();
    if !is_safe_release_filename(filename) {
        return HttpResponse::error(
            400,
            "INVALID_FILENAME",
            "نام فایل نامعتبر است (فقط حروف انگلیسی، عدد، - _ . و پسوند exe/tar.gz/zip/msi مجاز است).",
        );
    }
    if req.body.is_empty() {
        return HttpResponse::error(400, "EMPTY_FILE", "فایل ارسالی خالی است.");
    }
    let releases_dir = {
        let s = store.lock().unwrap();
        s.releases_dir.clone()
    };
    if let Err(e) = fs::create_dir_all(&releases_dir) {
        return HttpResponse::error(500, "MKDIR_FAILED", &format!("ایجاد پوشهreleases ناموفق بود: {e}"));
    }
    let tmp = releases_dir.join(format!("{filename}.tmp"));
    let dest = releases_dir.join(filename);
    if let Err(e) = fs::write(&tmp, &req.body).and_then(|_| {
        if dest.exists() {
            let _ = fs::remove_file(&dest);
        }
        fs::rename(&tmp, &dest)
    }) {
        return HttpResponse::error(500, "WRITE_FAILED", &format!("ذخیره فایل ناموفق بود: {e}"));
    }
    let sha = sha256_hex(&req.body);
    let size = req.body.len() as u64;
    {
        let mut s = store.lock().unwrap();
        s.audit(Some(actor_id), role, "release.uploaded", filename, &req.remote_ip, Json::obj());
        let _ = s.save();
    }
    let mut out = Json::obj();
    out.set("filename", Json::from(filename));
    out.set("size_bytes", Json::from(size));
    out.set("sha256", Json::from(sha));
    out.set("download_url", Json::from(format!("/api/v1/updates/download/{filename}")));
    HttpResponse::json(201, &out)
}

fn prune_old_client_installers(releases_dir: &std::path::Path, prefix: &str, keep_filename: &str) -> Vec<String> {
    let mut removed = Vec::new();
    let Ok(rd) = fs::read_dir(releases_dir) else {
        return removed;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(prefix) && lower.ends_with(".exe") && name != keep_filename {
            if fs::remove_file(&path).is_ok() {
                removed.push(name.to_owned());
            }
        }
    }
    removed
}

fn download_file_via_curl(url: &str, dest: &std::path::Path, bearer_token: Option<&str>) -> Result<(), String> {
    let ua = format!("nr-server/{}", env!("CARGO_PKG_VERSION"));
    let mut cmd = std::process::Command::new("curl");
    cmd.args(["-fsSL", "--max-time", "120", "-H", &format!("User-Agent: {ua}")]);
    if let Some(tok) = bearer_token {
        let t = tok.trim();
        if !t.is_empty() {
            cmd.args(["-H", &format!("Authorization: Bearer {t}")]);
        }
    }
    cmd.args(["-o", dest.to_str().ok_or("invalid dest path")?, url]);
    let out = cmd.output().map_err(|e| format!("اجرای curl ناموفق بود: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            "دانلود فایل از GitHub ناموفق بود.".to_owned()
        } else {
            format!("دانلود از GitHub ناموفق بود: {err}")
        });
    }
    Ok(())
}

fn handle_fetch_github_clients(
    store: &SharedStore,
    req: &HttpRequest,
    actor_id: &str,
    role: &str,
) -> HttpResponse {
    if role != "root_admin" {
        return HttpResponse::error(403, "FORBIDDEN_SCOPE", "فقط مدیر ارشد مجاز است.");
    }
    let repo = std::env::var("NR_UPDATE_REPO")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_UPDATE_REPO.to_owned());
    if !is_valid_github_repo(&repo) {
        return HttpResponse::error(400, "INVALID_REPO", "مقدار NR_UPDATE_REPO نامعتبر است.");
    }
    let gh_token = std::env::var("NR_GITHUB_TOKEN").ok();
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let (code, body) = match fetch_https_json(&api_url, gh_token.as_deref()) {
        Ok(pair) => pair,
        Err(e) => return HttpResponse::error(502, "GITHUB_ERROR", &e),
    };
    if code != 200 {
        return HttpResponse::error(
            502,
            "GITHUB_RELEASE_NOT_FOUND",
            &format!("دریافت آخرین Release از GitHub ناموفق بود (HTTP {code})."),
        );
    }
    let rel = match json::parse(&body) {
        Ok(j) => j,
        Err(_) => return HttpResponse::error(502, "INVALID_JSON", "پاسخ GitHub نامعتبر است."),
    };
    let tag = rel.get_str("tag_name").unwrap_or("").trim().to_owned();
    let ver = tag.trim_start_matches('v').trim_start_matches('V').to_owned();
    let assets = rel
        .get("assets")
        .and_then(Json::as_array)
        .map(|a| a.to_vec())
        .unwrap_or_default();

    let releases_dir = {
        let s = store.lock().unwrap();
        s.releases_dir.clone()
    };
    if let Err(e) = fs::create_dir_all(&releases_dir) {
        return HttpResponse::error(500, "MKDIR_FAILED", &format!("ایجاد پوشه releases ناموفق بود: {e}"));
    }

    let mut downloaded = Vec::new();
    let mut removed_all = Vec::new();

    for (mode, prefix) in [("user", "nr-user-setup-"), ("admin", "nr-admin-setup-")] {
        let asset_opt = assets.iter().find(|a| {
            let name = a.get_str("name").unwrap_or("").to_ascii_lowercase();
            name.starts_with(prefix) && name.ends_with(".exe")
        });
        let Some(asset) = asset_opt else {
            continue;
        };
        let filename = asset.get_str("name").unwrap_or("").trim().to_owned();
        let dl_url = asset
            .get_str("browser_download_url")
            .unwrap_or("")
            .trim()
            .to_owned();
        if !is_safe_release_filename(&filename) || !dl_url.starts_with("https://") {
            continue;
        }
        let tmp_path = releases_dir.join(format!("{filename}.tmp"));
        let dest_path = releases_dir.join(&filename);
        if let Err(e) = download_file_via_curl(&dl_url, &tmp_path, gh_token.as_deref()) {
            let _ = fs::remove_file(&tmp_path);
            return HttpResponse::error(502, "ASSET_DOWNLOAD_FAILED", &e);
        }
        let bytes = match fs::read(&tmp_path) {
            Ok(b) if b.len() >= 2 && b[0] == b'M' && b[1] == b'Z' => b,
            _ => {
                let _ = fs::remove_file(&tmp_path);
                return HttpResponse::error(502, "INVALID_ASSET", "فایل دانلودشده نصاب معتبر ویندوز نیست.");
            }
        };
        let sha = sha256_hex(&bytes);
        let size = bytes.len() as u64;
        if dest_path.exists() {
            let _ = fs::remove_file(&dest_path);
        }
        if let Err(e) = fs::rename(&tmp_path, &dest_path) {
            let _ = fs::remove_file(&tmp_path);
            return HttpResponse::error(500, "RENAME_FAILED", &format!("ذخیره فایل ناموفق بود: {e}"));
        }
        let removed = prune_old_client_installers(&releases_dir, prefix, &filename);
        removed_all.extend(removed);

        let mut fobj = Json::obj();
        fobj.set("mode", Json::from(mode));
        fobj.set("filename", Json::from(filename));
        fobj.set("size_bytes", Json::from(size));
        fobj.set("sha256", Json::from(sha));
        downloaded.push(fobj);
    }

    if downloaded.is_empty() {
        return HttpResponse::error(
            404,
            "NO_CLIENT_ASSETS",
            "هیچ فایل نصاب NR-User-Setup-*.exe یا NR-Admin-Setup-*.exe در آخرین Release گیتهاب یافت نشد.",
        );
    }

    {
        let mut s = store.lock().unwrap();
        s.audit(
            Some(actor_id),
            role,
            "release.fetched_from_github",
            &tag,
            &client_ip(req),
            Json::obj(),
        );
        let _ = s.save();
    }

    let mut out = Json::obj();
    out.set("tag", Json::from(tag));
    out.set("version", Json::from(ver));
    out.set("files", Json::Array(downloaded));
    out.set("removed_old", Json::Array(removed_all.into_iter().map(Json::from).collect()));
    HttpResponse::json(200, &out)
}

fn handle_update_download(store: &SharedStore, filename: &str) -> HttpResponse {
    if filename.contains("..") || filename.contains('/') || filename.contains('\\') || filename.is_empty() {
        return HttpResponse::error(400, "INVALID_FILENAME", "نام فایل نامعتبر است.");
    }
    let path = {
        let s = store.lock().unwrap();
        s.releases_dir.join(filename)
    };
    if !path.exists() {
        return HttpResponse::error(404, "FILE_NOT_FOUND", "فایل انتشار یافت نشد.");
    }
    match fs::read(&path) {
        Ok(bytes) => {
            let mut resp = HttpResponse::binary(filename, bytes.clone());
            resp.headers.push(("X-NR-SHA256".to_owned(), sha256_hex(&bytes)));
            resp
        }
        Err(_) => HttpResponse::error(500, "READ_ERROR", "خطا در خواندن فایل."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    fn test_store() -> (SharedStore, String, PathBuf) {
        let dir = std::env::temp_dir().join(format!("nr-server-test-{}", random_uuid_v4()));
        let store = Store::load_or_init(&dir, Some("test-ticket-secret".to_owned())).unwrap();
        let root_id = store
            .array("accounts")
            .iter()
            .find(|a| a.get_str("role") == Some("root_admin"))
            .and_then(|a| a.get_str("id"))
            .unwrap()
            .to_owned();
        (Arc::new(Mutex::new(store)), root_id, dir)
    }

    fn json_req(method: &str, path: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            query: Default::default(),
            headers: Default::default(),
            body: body.as_bytes().to_vec(),
            remote_ip: "127.0.0.1".to_owned(),
        }
    }

    fn parse_resp(resp: &HttpResponse) -> Json {
        json::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap()
    }

    #[test]
    fn create_admin_and_user_by_name_id_and_root() {
        let (store, root_id, dir) = test_store();

        // Reserved "root" reseller name rejected
        let r_bad = handle_create_reseller(
            &store,
            &json_req(
                "POST",
                "/api/v1/resellers",
                r#"{"display_name":"Root","email":"badroot@nr.test","password":"StrongPassword123"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(r_bad.status, 400);

        // Create two resellers
        let r1_resp = handle_create_reseller(
            &store,
            &json_req(
                "POST",
                "/api/v1/resellers",
                r#"{"display_name":"wwthcwre","email":"r1@nr.test","password":"StrongPassword123","max_admins":5,"max_live_users":100,"max_concurrent_sessions":20}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(r1_resp.status, 201);
        let r1 = parse_resp(&r1_resp);
        let r1_id = r1.get_str("id").unwrap().to_owned();
        let r1_acc_id = r1.get_str("account_id").unwrap().to_owned();

        // Duplicate reseller name rejected (case-insensitive)
        let r_dup = handle_create_reseller(
            &store,
            &json_req(
                "POST",
                "/api/v1/resellers",
                r#"{"display_name":"WWTHCWRE","email":"r1dup@nr.test","password":"StrongPassword123"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(r_dup.status, 409);

        // Create admin by reseller NAME (case-insensitive + whitespace)
        let a1_resp = handle_create_admin(
            &store,
            &json_req(
                "POST",
                "/api/v1/admins",
                r#"{"reseller_id":"  WWTHCWRE  ","display_name":"AdminAlpha","email":"a1@nr.test","password":"StrongPassword123","max_live_users":20,"max_concurrent_sessions":5}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(a1_resp.status, 201);
        let a1 = parse_resp(&a1_resp);
        assert_eq!(a1.get_str("reseller_id"), Some(r1_id.as_str()));
        assert_eq!(a1.get_str("reseller_name"), Some("wwthcwre"));

        // Create admin by reseller UUID id (backward compatible)
        let a2_body = format!(
            r#"{{"reseller_id":"{r1_id}","display_name":"AdminBeta","email":"a2@nr.test","password":"StrongPassword123","max_live_users":10,"max_concurrent_sessions":3}}"#
        );
        let a2_resp = handle_create_admin(
            &store,
            &json_req("POST", "/api/v1/admins", &a2_body),
            &root_id,
            "root_admin",
        );
        assert_eq!(a2_resp.status, 201);
        let a2 = parse_resp(&a2_resp);
        let a2_id = a2.get_str("id").unwrap().to_owned();

        // Create admin under "root" (no reseller required, no reseller quota ceiling)
        let a_root_resp = handle_create_admin(
            &store,
            &json_req(
                "POST",
                "/api/v1/admins",
                r#"{"reseller_id":" ROOT ","display_name":"AdminRoot","email":"aroot@nr.test","password":"StrongPassword123","max_live_users":500,"max_concurrent_sessions":100}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(a_root_resp.status, 201);
        let a_root = parse_resp(&a_root_resp);
        assert_eq!(a_root.get_str("reseller_id"), Some("root"));
        assert_eq!(a_root.get_str("reseller_name"), Some("مدیر ارشد (root)"));

        // Unknown reseller returns 404
        let a_missing = handle_create_admin(
            &store,
            &json_req(
                "POST",
                "/api/v1/admins",
                r#"{"reseller_id":"nonexistent","display_name":"NoRes","email":"nores@nr.test","password":"StrongPassword123"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(a_missing.status, 404);

        // Create user by admin NAME
        let u1_resp = handle_create_user(
            &store,
            &json_req(
                "POST",
                "/api/v1/users",
                r#"{"admin_id":"adminalpha","full_name":"User One","email":"u1@nr.test","password":"StrongPassword123"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(u1_resp.status, 201);
        let u1 = parse_resp(&u1_resp);
        assert_eq!(u1.get_str("admin_id"), a1.get_str("id"));
        assert_eq!(u1.get_str("reseller_id"), Some(r1_id.as_str()));
        assert_eq!(u1.get_str("admin_name"), Some("AdminAlpha"));
        assert_eq!(u1.get_str("public_id").unwrap().len(), 12);

        // Create user by admin UUID id
        let u2_body = format!(
            r#"{{"admin_id":"{a2_id}","full_name":"User Two","email":"u2@nr.test","password":"StrongPassword123"}}"#
        );
        let u2_resp = handle_create_user(
            &store,
            &json_req("POST", "/api/v1/users", &u2_body),
            &root_id,
            "root_admin",
        );
        assert_eq!(u2_resp.status, 201);
        let u2 = parse_resp(&u2_resp);
        assert_eq!(u2.get_str("admin_id"), Some(a2_id.as_str()));

        // Create user directly under "root"
        let u_root_resp = handle_create_user(
            &store,
            &json_req(
                "POST",
                "/api/v1/users",
                r#"{"admin_id":"root","full_name":"User Root","email":"uroot@nr.test","password":"StrongPassword123"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(u_root_resp.status, 201);
        let u_root = parse_resp(&u_root_resp);
        assert_eq!(u_root.get_str("admin_id"), Some("root"));
        assert_eq!(u_root.get_str("reseller_id"), Some("root"));
        assert_eq!(u_root.get_str("admin_name"), Some("مدیر ارشد (root)"));

        // Reseller cannot create a user under "root" or under AdminRoot
        let deny_root = handle_create_user(
            &store,
            &json_req(
                "POST",
                "/api/v1/users",
                r#"{"admin_id":"root","full_name":"Forbidden","email":"forb1@nr.test","password":"StrongPassword123"}"#,
            ),
            &r1_acc_id,
            "reseller",
        );
        assert_eq!(deny_root.status, 403);

        let deny_other = handle_create_user(
            &store,
            &json_req(
                "POST",
                "/api/v1/users",
                r#"{"admin_id":"AdminRoot","full_name":"Forbidden","email":"forb2@nr.test","password":"StrongPassword123"}"#,
            ),
            &r1_acc_id,
            "reseller",
        );
        assert_eq!(deny_other.status, 403);

        // Reseller CAN create a user under its own admin by name
        let allow_own = handle_create_user(
            &store,
            &json_req(
                "POST",
                "/api/v1/users",
                r#"{"admin_id":"AdminAlpha","full_name":"Own User","email":"own@nr.test","password":"StrongPassword123"}"#,
            ),
            &r1_acc_id,
            "reseller",
        );
        assert_eq!(allow_own.status, 201);

        // Reseller list_admins must NOT include AdminRoot
        let res_admins = parse_resp(&handle_list_admins(&store, &r1_acc_id, "reseller"));
        assert_eq!(res_admins.get("items").and_then(Json::as_array).unwrap().len(), 2);

        // Root list_users includes enriched full_name, email, admin_name
        let all_users = parse_resp(&handle_list_users(
            &store,
            &json_req("GET", "/api/v1/users", ""),
            &root_id,
            "root_admin",
        ));
        let items = all_users.get("items").and_then(Json::as_array).unwrap();
        assert_eq!(items.len(), 4);
        assert!(items.iter().any(|u| u.get_str("admin_name") == Some("مدیر ارشد (root)")
            && u.get_str("full_name") == Some("User Root")
            && u.get_str("email") == Some("uroot@nr.test")));

        // Ambiguous legacy duplicate reseller name returns 409
        {
            let mut s = store.lock().unwrap();
            let mut dup1 = Json::obj();
            dup1.set("id", Json::from("dup-1"));
            dup1.set("display_name", Json::from("DupRes"));
            dup1.set("email", Json::from("d1@nr.test"));
            dup1.set("is_active", Json::from(true));
            let mut dup2 = Json::obj();
            dup2.set("id", Json::from("dup-2"));
            dup2.set("display_name", Json::from("dupres"));
            dup2.set("email", Json::from("d2@nr.test"));
            dup2.set("is_active", Json::from(true));
            s.push("resellers", dup1);
            s.push("resellers", dup2);
        }
        let ambig = handle_create_admin(
            &store,
            &json_req(
                "POST",
                "/api/v1/admins",
                r#"{"reseller_id":"dupres","display_name":"AmbigAdmin","email":"amb@nr.test","password":"StrongPassword123"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(ambig.status, 409);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_update_helpers_and_apply_flow() {
        assert!(is_valid_github_repo("toofanusir-svg/NR"));
        assert!(!is_valid_github_repo("bad/repo/extra"));
        assert!(!is_valid_github_repo("bad;rm -rf /"));
        assert!(is_valid_git_branch("main"));
        assert!(is_valid_git_branch("release/v1.0"));
        assert!(!is_valid_git_branch("../evil"));
        assert!(!is_valid_git_branch("main;whoami"));
        assert!(commits_match("84c677a", "84c677a1234567890abcdef"));
        assert!(!commits_match("84c677a", "deadbeef1234567890"));
        assert!(!commits_match("unknown", "84c677a"));

        let (store, root_id, dir) = test_store();

        // Non-root cannot access update apply or status
        assert_eq!(
            handle_server_update_apply(
                &store,
                &json_req("POST", "/api/v1/updates/server/apply", "{}"),
                "someone",
                "admin",
            )
            .status,
            403
        );
        assert_eq!(handle_server_update_status(&store, "reseller").status, 403);

        // Before .updater_installed exists, apply returns 409 UPDATER_NOT_ENABLED
        let not_enabled = handle_server_update_apply(
            &store,
            &json_req(
                "POST",
                "/api/v1/updates/server/apply",
                r#"{"commit":"abcdef1234567","version":"0.2.0"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(not_enabled.status, 409);

        // Idle status initially
        let st0 = parse_resp(&handle_server_update_status(&store, "root_admin"));
        assert_eq!(st0.get_str("state"), Some("idle"));
        assert_eq!(st0.get_bool("updater_enabled"), Some(false));

        // Enable updater marker and trigger apply
        fs::write(dir.join(".updater_installed"), b"").unwrap();
        let applied = handle_server_update_apply(
            &store,
            &json_req(
                "POST",
                "/api/v1/updates/server/apply",
                r#"{"commit":"abcdef1234567","version":"0.2.0"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(applied.status, 202);
        assert!(dir.join("update-request.json").exists());

        // Second apply while queued is rejected with 409
        let dup = handle_server_update_apply(
            &store,
            &json_req("POST", "/api/v1/updates/server/apply", "{}"),
            &root_id,
            "root_admin",
        );
        assert_eq!(dup.status, 409);

        // Status reflects queued update
        let st1 = parse_resp(&handle_server_update_status(&store, "root_admin"));
        assert_eq!(st1.get_str("state"), Some("queued"));
        assert_eq!(st1.get_str("target_commit"), Some("abcdef1234567"));
        assert_eq!(st1.get_bool("updater_enabled"), Some(true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_id_claim_and_global_email_uniqueness() {
        let (store, root_id, dir) = test_store();

        // Claim 12-digit ID with NO login and NO admin
        let c1_resp = handle_claim_device_id(
            &store,
            &json_req(
                "POST",
                "/api/v1/devices/claim-id",
                r#"{"device_uid":"29043d82-80a7-4f67-a93d-1a91b5dd1ab4","hostname":"WIN-TEST","os_name":"Windows"}"#,
            ),
        );
        assert_eq!(c1_resp.status, 201);
        let c1 = parse_resp(&c1_resp);
        let pid1 = c1.get_str("public_id").unwrap().to_owned();
        let tok1 = c1.get_str("device_token").unwrap().to_owned();
        assert_eq!(pid1.len(), 12);
        assert_eq!(c1.get_str("admin_id"), Some("root"));
        assert_eq!(c1.get_str("presence"), Some("live"));

        // Re-claim with wrong/missing token is rejected
        let c_bad = handle_claim_device_id(
            &store,
            &json_req(
                "POST",
                "/api/v1/devices/claim-id",
                r#"{"device_uid":"29043d82-80a7-4f67-a93d-1a91b5dd1ab4","device_token":"wrong"}"#,
            ),
        );
        assert_eq!(c_bad.status, 403);

        // Re-claim with valid token returns same 12-digit ID
        let c2_body = format!(
            r#"{{"device_uid":"29043d82-80a7-4f67-a93d-1a91b5dd1ab4","device_token":"{tok1}"}}"#
        );
        let c2_resp = handle_claim_device_id(&store, &json_req("POST", "/api/v1/devices/claim-id", &c2_body));
        assert_eq!(c2_resp.status, 200);
        assert_eq!(parse_resp(&c2_resp).get_str("public_id"), Some(pid1.as_str()));

        // Guest heartbeat works with valid token and fails with wrong token
        let hb_ok = handle_guest_heartbeat(&store, &json_req("POST", "/api/v1/devices/guest-heartbeat", &c2_body));
        assert_eq!(hb_ok.status, 200);
        let hb_bad = handle_guest_heartbeat(
            &store,
            &json_req(
                "POST",
                "/api/v1/devices/guest-heartbeat",
                r#"{"device_uid":"29043d82-80a7-4f67-a93d-1a91b5dd1ab4","device_token":"nope"}"#,
            ),
        );
        assert_eq!(hb_bad.status, 403);

        // Empty email login never matches guest record
        let empty_login = handle_login(
            &store,
            &json_req("POST", "/api/v1/auth/login", r#"{"identifier":"","password":""}"#),
        );
        assert_eq!(empty_login.status, 400);

        // Public register WITHOUT admin_security_code succeeds
        let reg1 = handle_register(
            &store,
            &json_req(
                "POST",
                "/api/v1/auth/register",
                r#"{"full_name":"NoAdmin User","email":"Unique@Example.COM","password":"StrongPassword123"}"#,
            ),
        );
        assert_eq!(reg1.status, 201);

        // Duplicate email (different case/whitespace) rejected across register, reseller, admin, user
        let reg_dup = handle_register(
            &store,
            &json_req(
                "POST",
                "/api/v1/auth/register",
                r#"{"full_name":"Dup","email":"  unique@example.com ","password":"StrongPassword123"}"#,
            ),
        );
        assert_eq!(reg_dup.status, 409);

        let res_dup = handle_create_reseller(
            &store,
            &json_req(
                "POST",
                "/api/v1/resellers",
                r#"{"display_name":"ResDup","email":"UNIQUE@example.com","password":"StrongPassword123"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(res_dup.status, 409);

        let adm_dup = handle_create_admin(
            &store,
            &json_req(
                "POST",
                "/api/v1/admins",
                r#"{"reseller_id":"root","display_name":"AdmDup","email":"unique@example.com","password":"StrongPassword123"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(adm_dup.status, 409);

        let usr_dup = handle_create_user(
            &store,
            &json_req(
                "POST",
                "/api/v1/users",
                r#"{"admin_id":"root","full_name":"UsrDup","email":"unique@example.com","password":"StrongPassword123"}"#,
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(usr_dup.status, 409);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn role_scoped_stats_sessions_and_guest_session_request() {
        let (store, root_id, dir) = test_store();

        // Create two guest devices (no login, no admin)
        let g1 = parse_resp(&handle_claim_device_id(
            &store,
            &json_req("POST", "/api/v1/devices/claim-id", r#"{"device_uid":"guest-device-0001","hostname":"PC-1"}"#),
        ));
        let g2 = parse_resp(&handle_claim_device_id(
            &store,
            &json_req("POST", "/api/v1/devices/claim-id", r#"{"device_uid":"guest-device-0002","hostname":"PC-2"}"#),
        ));
        let g1_tok = g1.get_str("device_token").unwrap().to_owned();
        let g2_pid = g2.get_str("public_id").unwrap().to_owned();

        // Guest device 1 can request a remote session to guest device 2 with NO login and NO admin
        let gs_body = format!(
            r#"{{"device_uid":"guest-device-0001","device_token":"{g1_tok}","target_public_id":"{g2_pid}"}}"#
        );
        let gs_resp = handle_guest_session_request(
            &store,
            &json_req("POST", "/api/v1/sessions/guest-request", &gs_body),
        );
        assert_eq!(gs_resp.status, 201);
        assert!(parse_resp(&gs_resp).get("ticket").is_some());

        // Seed two resellers, two admins, and users directly for fast scope testing
        {
            let mut s = store.lock().unwrap();
            for (rid, r_acc, rname, aid, a_acc, aname, uid, u_acc, pid) in [
                ("res-1", "racc-1", "ResOne", "adm-1", "aacc-1", "AdmOne", "usr-1", "uacc-1", "111111111111"),
                ("res-2", "racc-2", "ResTwo", "adm-2", "aacc-2", "AdmTwo", "usr-2", "uacc-2", "222222222222"),
            ] {
                let mut r = Json::obj();
                r.set("id", Json::from(rid));
                r.set("account_id", Json::from(r_acc));
                r.set("display_name", Json::from(rname));
                r.set("email", Json::from(format!("{rid}@nr.test")));
                r.set("max_admins", Json::from(5u32));
                r.set("max_live_users", Json::from(50u32));
                r.set("max_concurrent_sessions", Json::from(10u32));
                r.set("is_active", Json::from(true));
                s.push("resellers", r);

                let mut a = Json::obj();
                a.set("id", Json::from(aid));
                a.set("account_id", Json::from(a_acc));
                a.set("reseller_id", Json::from(rid));
                a.set("display_name", Json::from(aname));
                a.set("email", Json::from(format!("{aid}@nr.test")));
                a.set("max_live_users", Json::from(20u32));
                a.set("max_concurrent_sessions", Json::from(5u32));
                a.set("allow_file_transfer", Json::from(true));
                a.set("is_active", Json::from(true));
                s.push("admins", a);

                let mut u = Json::obj();
                u.set("id", Json::from(uid));
                u.set("account_id", Json::from(u_acc));
                u.set("public_id", Json::from(pid));
                u.set("admin_id", Json::from(aid));
                u.set("reseller_id", Json::from(rid));
                u.set("is_active", Json::from(true));
                s.push("users", u);

                let mut sess = Json::obj();
                sess.set("id", Json::from(format!("sess-{rid}")));
                sess.set("admin_id", Json::from(aid));
                sess.set("reseller_id", Json::from(rid));
                sess.set("result", Json::from("active"));
                s.push("remote_sessions", sess);
            }
        }

        // Root sees everything
        let root_stats = parse_resp(&handle_stats_overview(&store, &root_id, "root_admin"));
        assert_eq!(root_stats.get_u32("resellers_count"), Some(2));
        assert_eq!(root_stats.get_u32("admins_count"), Some(2));
        assert_eq!(root_stats.get_u32("users_count"), Some(4)); // 2 guests + 2 scoped

        // Reseller 1 sees ONLY its own scope — no resellers_count, relays_count, or releases_count
        let r1_stats = parse_resp(&handle_stats_overview(&store, "racc-1", "reseller"));
        assert_eq!(r1_stats.get_str("reseller_name"), Some("ResOne"));
        assert_eq!(r1_stats.get_u32("admins_count"), Some(1));
        assert_eq!(r1_stats.get_u32("users_count"), Some(1));
        assert_eq!(r1_stats.get_u32("active_sessions_count"), Some(1));
        assert!(r1_stats.get("resellers_count").is_none());
        assert!(r1_stats.get("relays_count").is_none());
        assert!(r1_stats.get("releases_count").is_none());

        // Admin 1 sees ONLY its own users + parent reseller name — no resellers_count or admins_count
        let a1_stats = parse_resp(&handle_stats_overview(&store, "aacc-1", "admin"));
        assert_eq!(a1_stats.get_str("admin_name"), Some("AdmOne"));
        assert_eq!(a1_stats.get_str("reseller_name"), Some("ResOne"));
        assert_eq!(a1_stats.get_u32("users_count"), Some(1));
        assert_eq!(a1_stats.get_u32("active_sessions_count"), Some(1));
        assert!(a1_stats.get("resellers_count").is_none());
        assert!(a1_stats.get("admins_count").is_none());
        assert!(a1_stats.get("relays_count").is_none());
        assert!(a1_stats.get("releases_count").is_none());

        // Admin 1 sessions list contains ONLY its own session
        let a1_sess = parse_resp(&handle_list_sessions(&store, "aacc-1", "admin"));
        assert_eq!(a1_sess.get("items").and_then(Json::as_array).unwrap().len(), 1);

        // User 1 sees ONLY its own public_id and admin_name
        let u1_stats = parse_resp(&handle_stats_overview(&store, "uacc-1", "user"));
        assert_eq!(u1_stats.get_str("public_id"), Some("111111111111"));
        assert_eq!(u1_stats.get_str("admin_name"), Some("AdmOne"));
        assert!(u1_stats.get("users_count").is_none());
        assert!(u1_stats.get("resellers_count").is_none());

        // ?presence=live returns only the 2 live guest devices for root
        let mut live_req = json_req("GET", "/api/v1/users", "");
        live_req.query.insert("presence".to_owned(), "live".to_owned());
        let live_users = parse_resp(&handle_list_users(&store, &live_req, &root_id, "root_admin"));
        assert_eq!(live_users.get("items").and_then(Json::as_array).unwrap().len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_app_upload_and_role_filtered_downloads() {
        assert!(is_safe_release_filename("NR-User-Setup-0.1.0.exe"));
        assert!(is_safe_release_filename("nr-server-0.2.0.tar.gz"));
        assert!(!is_safe_release_filename("../evil.exe"));
        assert!(!is_safe_release_filename("sub/file.exe"));
        assert!(!is_safe_release_filename("script.sh"));

        let (store, root_id, dir) = test_store();

        // Non-root cannot upload
        let mut deny_up = json_req("POST", "/api/v1/updates/upload", "");
        deny_up.query.insert("filename".to_owned(), "NR-User-Setup-0.1.0.exe".to_owned());
        deny_up.body = b"MZfake".to_vec();
        assert_eq!(handle_upload_release_file(&store, &deny_up, "x", "admin").status, 403);

        // Root uploads user and admin installers
        let mut up_u = json_req("POST", "/api/v1/updates/upload", "");
        up_u.query.insert("filename".to_owned(), "NR-User-Setup-0.1.0.exe".to_owned());
        up_u.body = b"MZuser-installer-bytes".to_vec();
        assert_eq!(handle_upload_release_file(&store, &up_u, &root_id, "root_admin").status, 201);

        let mut up_a = json_req("POST", "/api/v1/updates/upload", "");
        up_a.query.insert("filename".to_owned(), "NR-Admin-Setup-0.1.0.exe".to_owned());
        up_a.body = b"MZadmin-installer-bytes".to_vec();
        assert_eq!(handle_upload_release_file(&store, &up_a, &root_id, "root_admin").status, 201);

        // Unauthenticated listing returns ONLY user app
        let anon_list = parse_resp(&handle_list_app_downloads(&store, &json_req("GET", "/api/v1/downloads/apps", "")));
        let anon_apps = anon_list.get("apps").and_then(Json::as_array).unwrap();
        assert_eq!(anon_apps.len(), 1);
        assert_eq!(anon_apps[0].get_str("mode"), Some("user"));
        assert_eq!(anon_apps[0].get_bool("available"), Some(true));

        // Root Bearer token listing returns BOTH user and admin apps
        let root_tok = store
            .lock()
            .unwrap()
            .issue_tokens(&root_id, "root_admin", "127.0.0.1", "test")
            .unwrap()
            .get_str("access_token")
            .unwrap()
            .to_owned();
        let mut auth_list_req = json_req("GET", "/api/v1/downloads/apps", "");
        auth_list_req
            .headers
            .insert("authorization".to_owned(), format!("Bearer {root_tok}"));
        let auth_list = parse_resp(&handle_list_app_downloads(&store, &auth_list_req));
        let auth_apps = auth_list.get("apps").and_then(Json::as_array).unwrap();
        assert_eq!(auth_apps.len(), 2);
        assert!(auth_apps.iter().any(|a| a.get_str("mode") == Some("admin") && a.get_bool("available") == Some(true)));

        // Direct download serves exact bytes
        let dl_u = handle_download_client_app(&store, "user");
        assert_eq!(dl_u.status, 200);
        assert_eq!(dl_u.body, b"MZuser-installer-bytes");
        let dl_a = handle_download_client_app(&store, "admin");
        assert_eq!(dl_a.status, 200);
        assert_eq!(dl_a.body, b"MZadmin-installer-bytes");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_session_consent_frame_and_input_relay() {
        let (store, _root_id, dir) = test_store();

        let g1 = parse_resp(&handle_claim_device_id(
            &store,
            &json_req("POST", "/api/v1/devices/claim-id", r#"{"device_uid":"host-a-0000001","hostname":"A"}"#),
        ));
        let g2 = parse_resp(&handle_claim_device_id(
            &store,
            &json_req("POST", "/api/v1/devices/claim-id", r#"{"device_uid":"host-b-0000002","hostname":"B"}"#),
        ));
        let g1_tok = g1.get_str("device_token").unwrap().to_owned();
        let g2_tok = g2.get_str("device_token").unwrap().to_owned();
        let g2_pid = g2.get_str("public_id").unwrap().to_owned();

        // Guest 1 requests remote session to Guest 2
        let req_body = format!(
            r#"{{"device_uid":"host-a-0000001","device_token":"{g1_tok}","target_public_id":"{g2_pid}"}}"#
        );
        let sess_resp = parse_resp(&handle_guest_session_request(
            &store,
            &json_req("POST", "/api/v1/sessions/guest-request", &req_body),
        ));
        let sid = sess_resp.get_str("session_id").unwrap().to_owned();
        let sup_tok = sess_resp.get_str("supporter_token").unwrap().to_owned();
        assert_eq!(sess_resp.get_str("state"), Some("pending"));

        // Guest 2 polls heartbeat and receives pending request with supportee_token
        let hb_body = format!(r#"{{"device_uid":"host-b-0000002","device_token":"{g2_tok}"}}"#);
        let hb = parse_resp(&handle_guest_heartbeat(
            &store,
            &json_req("POST", "/api/v1/devices/guest-heartbeat", &hb_body),
        ));
        let pending = hb.get("pending_sessions").and_then(Json::as_array).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].get_str("session_id"), Some(sid.as_str()));
        let see_tok = pending[0].get_str("supportee_token").unwrap().to_owned();

        // Wrong token cannot accept
        let bad_acc = format!(r#"{{"session_id":"{sid}","supportee_token":"bad","accept":true}}"#);
        assert_eq!(handle_session_respond(&store, &json_req("POST", "/api/v1/sessions/respond", &bad_acc)).status, 403);

        // Guest 2 accepts
        let ok_acc = format!(r#"{{"session_id":"{sid}","supportee_token":"{see_tok}","accept":true}}"#);
        let acc_resp = parse_resp(&handle_session_respond(&store, &json_req("POST", "/api/v1/sessions/respond", &ok_acc)));
        assert_eq!(acc_resp.get_str("state"), Some("active"));

        // Guest 2 uploads frame
        let mut up_frame = json_req("POST", "/api/v1/sessions/frame", "");
        up_frame.query.insert("session_id".to_owned(), sid.clone());
        up_frame.query.insert("token".to_owned(), see_tok.clone());
        up_frame.query.insert("w".to_owned(), "1280".to_owned());
        up_frame.query.insert("h".to_owned(), "720".to_owned());
        up_frame.headers.insert("content-type".to_owned(), "image/jpeg".to_owned());
        up_frame.body = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x01, 0x02, 0xFF, 0xD9];
        assert_eq!(handle_session_frame_upload(&store, &up_frame).status, 204);

        // Guest 1 downloads frame
        let mut dl_frame = json_req("GET", "/api/v1/sessions/frame", "");
        dl_frame.query.insert("session_id".to_owned(), sid.clone());
        dl_frame.query.insert("token".to_owned(), sup_tok.clone());
        dl_frame.query.insert("after_seq".to_owned(), "0".to_owned());
        let dl_resp = handle_session_frame_download(&store, &dl_frame);
        assert_eq!(dl_resp.status, 200);
        assert_eq!(dl_resp.body, up_frame.body);

        // Same after_seq returns 204
        dl_frame.query.insert("after_seq".to_owned(), "1".to_owned());
        assert_eq!(handle_session_frame_download(&store, &dl_frame).status, 204);

        // Input push & pop + live quality & protocol switching
        let q_body = format!(r#"{{"session_id":"{sid}","token":"{sup_tok}","quality":"speed_priority"}}"#);
        let q_resp = parse_resp(&handle_session_quality(&store, &json_req("POST", "/api/v1/sessions/quality", &q_body)));
        assert_eq!(q_resp.get_str("quality"), Some("speed_priority"));

        let p_body = format!(r#"{{"session_id":"{sid}","token":"{sup_tok}","protocol":"video_stream"}}"#);
        let p_resp = parse_resp(&handle_session_protocol(&store, &json_req("POST", "/api/v1/sessions/protocol", &p_body)));
        assert_eq!(p_resp.get_str("protocol"), Some("video_stream"));

        let in_body = format!(
            r#"{{"session_id":"{sid}","token":"{sup_tok}","events":[{{"type":"move","x":0.5,"y":0.5}}]}}"#
        );
        assert_eq!(handle_session_input_push(&store, &json_req("POST", "/api/v1/sessions/input", &in_body)).status, 204);
        let mut pop_req = json_req("GET", "/api/v1/sessions/input", "");
        pop_req.query.insert("session_id".to_owned(), sid.clone());
        pop_req.query.insert("token".to_owned(), see_tok.clone());
        let popped = parse_resp(&handle_session_input_pop(&store, &pop_req));
        assert_eq!(popped.get("events").and_then(Json::as_array).unwrap().len(), 1);
        assert_eq!(popped.get_str("quality"), Some("speed_priority"));
        assert_eq!(popped.get_str("protocol"), Some("video_stream"));

        // Verify prune_old_client_installers deletes old versions and keeps the new one
        let rel_dir = dir.join("releases");
        fs::write(rel_dir.join("NR-User-Setup-0.1.0.exe"), b"old").unwrap();
        fs::write(rel_dir.join("NR-User-Setup-0.2.0.exe"), b"old2").unwrap();
        fs::write(rel_dir.join("NR-User-Setup-0.4.0.exe"), b"new").unwrap();
        let removed = prune_old_client_installers(&rel_dir, "nr-user-setup-", "NR-User-Setup-0.4.0.exe");
        assert_eq!(removed.len(), 2);
        assert!(rel_dir.join("NR-User-Setup-0.4.0.exe").exists());
        assert!(!rel_dir.join("NR-User-Setup-0.1.0.exe").exists());

        // End session
        let end_body = format!(r#"{{"session_id":"{sid}","token":"{sup_tok}"}}"#);
        let ended = parse_resp(&handle_session_end(&store, &json_req("POST", "/api/v1/sessions/end", &end_body)));
        assert_eq!(ended.get_str("state"), Some("ended"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ban_list_and_unban_by_ip_or_email() {
        let (store, root_id, dir) = test_store();
        let now = now_unix_secs();

        {
            let mut s = store.lock().unwrap();
            let key = format!("acc_ip:{}", Store::hash_key("bad@nr.test|10.20.30.40"));
            for _ in 0..3 {
                record_failed_attempt(&mut s, &key, None, "10.20.30.40", "bad@nr.test", now);
            }
            let _ = s.save();
        }

        // Non-root cannot view or unban
        assert_eq!(handle_list_bans(&store, "admin").status, 403);
        assert_eq!(
            handle_unban(&store, &json_req("POST", "/api/v1/security/bans/unban", r#"{"ip":"10.20.30.40"}"#), "a", "admin").status,
            403
        );

        // Root sees the banned IP and email
        let bans_resp = parse_resp(&handle_list_bans(&store, "root_admin"));
        let items = bans_resp.get("items").and_then(Json::as_array).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].get_str("ip"), Some("10.20.30.40"));
        assert_eq!(items[0].get_str("identifier"), Some("bad@nr.test"));

        // Unban by IP
        let unban_resp = parse_resp(&handle_unban(
            &store,
            &json_req("POST", "/api/v1/security/bans/unban", r#"{"ip":"10.20.30.40"}"#),
            &root_id,
            "root_admin",
        ));
        assert_eq!(unban_resp.get_u64("released_count"), Some(1));

        // Ban list is now empty
        let after = parse_resp(&handle_list_bans(&store, "root_admin"));
        assert_eq!(after.get("items").and_then(Json::as_array).unwrap().len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crud_profiles_and_rdp_protocol() {
        let (store, root_id, dir) = test_store();

        // Seed reseller, admin, user, device directly
        {
            let mut s = store.lock().unwrap();
            let mut r = Json::obj();
            r.set("id", Json::from("r-1"));
            r.set("account_id", Json::from("ra-1"));
            r.set("display_name", Json::from("ResOne"));
            r.set("email", Json::from("r1@nr.test"));
            r.set("max_admins", Json::from(5u32));
            r.set("max_live_users", Json::from(50u32));
            r.set("max_concurrent_sessions", Json::from(10u32));
            r.set("is_active", Json::from(true));
            s.push("resellers", r);

            let mut ra = Json::obj();
            ra.set("id", Json::from("ra-1"));
            ra.set("role", Json::from("reseller"));
            ra.set("full_name", Json::from("ResOne"));
            ra.set("email", Json::from("r1@nr.test"));
            ra.set("status", Json::from("active"));
            s.push("accounts", ra);

            let mut a = Json::obj();
            a.set("id", Json::from("a-1"));
            a.set("account_id", Json::from("aa-1"));
            a.set("reseller_id", Json::from("r-1"));
            a.set("display_name", Json::from("AdmOne"));
            a.set("email", Json::from("a1@nr.test"));
            a.set("max_live_users", Json::from(20u32));
            a.set("max_concurrent_sessions", Json::from(5u32));
            a.set("allow_file_transfer", Json::from(true));
            a.set("allow_clipboard", Json::from(true));
            a.set("is_active", Json::from(true));
            s.push("admins", a);

            let mut aa = Json::obj();
            aa.set("id", Json::from("aa-1"));
            aa.set("role", Json::from("admin"));
            aa.set("full_name", Json::from("AdmOne"));
            aa.set("email", Json::from("a1@nr.test"));
            aa.set("status", Json::from("active"));
            s.push("accounts", aa);

            let mut u = Json::obj();
            u.set("id", Json::from("u-1"));
            u.set("account_id", Json::from("ua-1"));
            u.set("public_id", Json::from("999888777666"));
            u.set("admin_id", Json::from("a-1"));
            u.set("reseller_id", Json::from("r-1"));
            u.set("is_active", Json::from(true));
            s.push("users", u);

            let mut ua = Json::obj();
            ua.set("id", Json::from("ua-1"));
            ua.set("role", Json::from("user"));
            ua.set("full_name", Json::from("UserOne"));
            ua.set("email", Json::from("u1@nr.test"));
            ua.set("status", Json::from("active"));
            s.push("accounts", ua);

            let mut dev = Json::obj();
            dev.set("id", Json::from("d-1"));
            dev.set("user_id", Json::from("u-1"));
            dev.set("last_ip", Json::from("172.18.102.55"));
            s.push("devices", dev);
        }

        // Profiles return enriched fields
        let rp = parse_resp(&handle_get_reseller(&store, "r-1", "root_admin"));
        assert_eq!(rp.get_u32("users_count"), Some(1));
        let ap = parse_resp(&handle_get_admin(&store, "a-1", "ra-1", "reseller"));
        assert_eq!(ap.get_str("reseller_name"), Some("ResOne"));
        let up = parse_resp(&handle_get_user(&store, "u-1", "aa-1", "admin"));
        assert_eq!(up.get_str("full_name"), Some("UserOne"));
        assert_eq!(up.get_str("last_ip"), Some("172.18.102.55"));

        // Edit admin & user
        let pa = handle_patch_admin(&store, &json_req("PATCH", "/api/v1/admins/a-1", r#"{"display_name":"AdmRenamed","allow_file_transfer":false}"#), "a-1", "ra-1", "reseller");
        assert_eq!(pa.status, 200);
        assert_eq!(parse_resp(&pa).get_str("display_name"), Some("AdmRenamed"));

        let pu = handle_patch_user(&store, &json_req("PATCH", "/api/v1/users/u-1", r#"{"full_name":"UserRenamed","phone":"09120000000"}"#), "u-1", "aa-1", "admin");
        assert_eq!(pu.status, 200);
        assert_eq!(parse_resp(&pu).get_str("full_name"), Some("UserRenamed"));

        // RDP protocol works on session request + status returns target_ip
        let sresp = parse_resp(&handle_request_remote_session(
            &store,
            &json_req("POST", "/api/v1/sessions/request", r#"{"target_public_id":"999888777666","protocol":"rdp"}"#),
            &root_id,
            "root_admin",
        ));
        assert_eq!(sresp.get_str("protocol"), Some("rdp"));
        let sid = sresp.get_str("session_id").unwrap();
        let tok = sresp.get_str("supporter_token").unwrap();
        let mut st_req = json_req("GET", "/api/v1/sessions/status", "");
        st_req.query.insert("session_id".to_owned(), sid.to_owned());
        st_req.query.insert("token".to_owned(), tok.to_owned());
        let st = parse_resp(&handle_session_status(&store, &st_req));
        assert_eq!(st.get_str("protocol"), Some("rdp"));
        assert_eq!(st.get_str("target_ip"), Some("172.18.102.55"));

        // Delete reseller with force=1 detaches child admin to root; delete admin detaches user to root; delete user retires id
        let mut dr = json_req("DELETE", "/api/v1/resellers/r-1", "");
        dr.query.insert("force".to_owned(), "1".to_owned());
        assert_eq!(handle_delete_reseller(&store, &dr, "r-1", &root_id, "root_admin").status, 200);
        assert_eq!(parse_resp(&handle_get_admin(&store, "a-1", &root_id, "root_admin")).get_str("reseller_id"), Some("root"));
        assert_eq!(handle_delete_admin(&store, "a-1", &root_id, "root_admin", "127.0.0.1").status, 200);
        assert_eq!(parse_resp(&handle_get_user(&store, "u-1", &root_id, "root_admin")).get_str("admin_id"), Some("root"));
        assert_eq!(handle_delete_user(&store, "u-1", &root_id, "root_admin", "127.0.0.1").status, 200);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn logged_in_user_heartbeat_presence_and_lan_ip() {
        let (store, _root_id, dir) = test_store();

        // Seed user 3333 directly
        let (acc_id, user_id, pid) = ("uacc-3333", "usr-3333", "333333333333");
        {
            let mut s = store.lock().unwrap();
            let mut acc = Json::obj();
            acc.set("id", Json::from(acc_id));
            acc.set("role", Json::from("user"));
            acc.set("full_name", Json::from("User 3333"));
            acc.set("email", Json::from("3333@3333.com"));
            acc.set("status", Json::from("active"));
            s.push("accounts", acc);

            let mut u = Json::obj();
            u.set("id", Json::from(user_id));
            u.set("account_id", Json::from(acc_id));
            u.set("public_id", Json::from(pid));
            u.set("admin_id", Json::from("root"));
            u.set("reseller_id", Json::from("root"));
            u.set("is_active", Json::from(true));
            s.push("users", u);
        }

        // Send user-heartbeat with lan_ip from loopback proxy
        let hb_resp = parse_resp(&handle_user_heartbeat(
            &store,
            &json_req(
                "POST",
                "/api/v1/devices/user-heartbeat",
                r#"{"device_uid":"dev-3333","hostname":"PC-3333","lan_ip":"172.18.102.77"}"#,
            ),
            acc_id,
        ));
        assert_eq!(hb_resp.get_str("status"), Some("live"));
        assert_eq!(hb_resp.get_str("public_id"), Some(pid));

        // User 3333 now shows as live AND device last_ip is real LAN IP (NOT 127.0.0.1!)
        let mut live_req = json_req("GET", "/api/v1/users", "");
        live_req.query.insert("presence".to_owned(), "live".to_owned());
        let live_users = parse_resp(&handle_list_users(&store, &live_req, acc_id, "user"));
        let items = live_users.get("items").and_then(Json::as_array).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].get_str("public_id"), Some(pid));
        assert_eq!(items[0].get_str("presence"), Some("live"));

        let profile = parse_resp(&handle_get_user(&store, user_id, _root_id.as_str(), "root_admin"));
        assert_eq!(profile.get_str("last_ip"), Some("172.18.102.77"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2p_signaling_and_encrypted_rdp_tunnel() {
        let (store, root_id, dir) = test_store();
        {
            let mut s = store.lock().unwrap();
            let mut u = Json::obj();
            u.set("id", Json::from("usr-nat-1"));
            u.set("account_id", Json::from("acc-nat-1"));
            u.set("public_id", Json::from("444444444444"));
            u.set("admin_id", Json::from("root"));
            u.set("reseller_id", Json::from("root"));
            u.set("is_active", Json::from(true));
            s.push("users", u);
        }

        let sresp = parse_resp(&handle_request_remote_session(
            &store,
            &json_req(
                "POST",
                "/api/v1/sessions/request",
                r#"{"target_public_id":"444444444444","protocol":"video_stream"}"#,
            ),
            &root_id,
            "root_admin",
        ));
        let sid = sresp.get_str("session_id").unwrap().to_owned();
        let sup_tok = sresp.get_str("supporter_token").unwrap().to_owned();
        let see_tok = {
            let s = store.lock().unwrap();
            let h = s.hub.lock().unwrap();
            h.sessions.get(&sid).unwrap().supportee_token.clone()
        };

        // Supporter & supportee share the exact same public NAT IP (185.5.5.5) with different ports
        let sup_sig = parse_resp(&handle_session_p2p_signal_post(
            &store,
            &json_req(
                "POST",
                "/api/v1/sessions/p2p/signal",
                &format!(
                    r#"{{"session_id":"{sid}","token":"{sup_tok}","candidates":["192.168.1.10:50001","185.5.5.5:41001","not-an-ip"],"mode":"p2p_probing"}}"#
                ),
            ),
        ));
        let see_sig = parse_resp(&handle_session_p2p_signal_post(
            &store,
            &json_req(
                "POST",
                "/api/v1/sessions/p2p/signal",
                &format!(
                    r#"{{"session_id":"{sid}","token":"{see_tok}","candidates":["10.0.0.20:50002","185.5.5.5:41002"],"mode":"direct_udp","rtt_ms":18}}"#
                ),
            ),
        ));
        let k1 = sup_sig.get_str("p2p_key").unwrap();
        assert_eq!(k1.len(), 64);
        assert_eq!(Some(k1), see_sig.get_str("p2p_key"));
        // Supportee sees only valid supporter candidates
        let sup_cands = see_sig.get("peer_candidates").and_then(Json::as_array).unwrap();
        assert_eq!(sup_cands.len(), 2);
        assert_eq!(sup_cands[0].as_str(), Some("192.168.1.10:50001"));
        assert_eq!(sup_cands[1].as_str(), Some("185.5.5.5:41001"));

        // Supporter now sees supportee's candidates and RTT
        let mut get_req = json_req("GET", "/api/v1/sessions/p2p/signal", "");
        get_req.query.insert("session_id".to_owned(), sid.clone());
        get_req.query.insert("token".to_owned(), sup_tok.clone());
        let sup_poll = parse_resp(&handle_session_p2p_signal_get(&store, &get_req));
        assert_eq!(sup_poll.get_str("peer_mode"), Some("direct_udp"));
        assert_eq!(sup_poll.get_u32("peer_rtt_ms"), Some(18));

        // Activate session, then verify ordered bidirectional RDP tunnel queues
        let _ = handle_session_respond(
            &store,
            &json_req(
                "POST",
                "/api/v1/sessions/respond",
                &format!(r#"{{"session_id":"{sid}","supportee_token":"{see_tok}","accept":true}}"#),
            ),
        );
        let push_r = handle_session_tunnel_push(
            &store,
            &json_req(
                "POST",
                "/api/v1/sessions/tunnel",
                &format!(
                    r#"{{"session_id":"{sid}","token":"{sup_tok}","packets":[{{"conn_id":1,"op":"open"}},{{"conn_id":1,"op":"data","n":"abc","d":"xyz"}}]}}"#
                ),
            ),
        );
        assert_eq!(push_r.status, 204);

        let mut pop_req = json_req("GET", "/api/v1/sessions/tunnel", "");
        pop_req.query.insert("session_id".to_owned(), sid.clone());
        pop_req.query.insert("token".to_owned(), see_tok.clone());
        pop_req.query.insert("wait_ms".to_owned(), "10".to_owned());
        let popped = parse_resp(&handle_session_tunnel_pop(&store, &pop_req));
        let pkts = popped.get("packets").and_then(Json::as_array).unwrap();
        assert_eq!(pkts.len(), 2);
        assert_eq!(pkts[0].get_str("op"), Some("open"));
        assert_eq!(pkts[1].get_str("d"), Some("xyz"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_time_password_auto_accept() {
        let (store, root_id, dir) = test_store();
        let pw_hash = sha256_hex(b"k7m9p2");
        let claim = parse_resp(&handle_claim_device_id(
            &store,
            &json_req(
                "POST",
                "/api/v1/devices/claim-id",
                &format!(r#"{{"device_uid":"dev-otp-test-1","hostname":"PC-OTP","access_password_hash":"{pw_hash}"}}"#),
            ),
        ));
        let pid = claim.get_str("public_id").unwrap().to_owned();

        // Wrong password is rejected immediately with PASSWORD_INVALID (403)
        let bad_resp = handle_request_remote_session(
            &store,
            &json_req(
                "POST",
                "/api/v1/sessions/request",
                &format!(r#"{{"target_public_id":"{pid}","access_password":"wrong"}}"#),
            ),
            &root_id,
            "root_admin",
        );
        assert_eq!(bad_resp.status, 403);
        let bad = parse_resp(&bad_resp);
        assert_eq!(bad.get("error").and_then(|e| e.get_str("code")), Some("PASSWORD_INVALID"));

        // Empty password stays pending (manual approval)
        let manual = parse_resp(&handle_request_remote_session(
            &store,
            &json_req(
                "POST",
                "/api/v1/sessions/request",
                &format!(r#"{{"target_public_id":"{pid}"}}"#),
            ),
            &root_id,
            "root_admin",
        ));
        assert_eq!(manual.get_str("state"), Some("pending"));
        assert_eq!(manual.get_bool("auto_accepted"), Some(false));

        // Correct password auto-accepts!
        let ok = parse_resp(&handle_request_remote_session(
            &store,
            &json_req(
                "POST",
                "/api/v1/sessions/request",
                &format!(r#"{{"target_public_id":"{pid}","access_password":"k7m9p2"}}"#),
            ),
            &root_id,
            "root_admin",
        ));
        assert_eq!(ok.get_str("state"), Some("active"));
        assert_eq!(ok.get_bool("auto_accepted"), Some(true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dual_passwords_permanent_and_one_time_both_work() {
        let (store, root_id, dir) = test_store();
        let otp_hash = sha256_hex(b"otp123");
        let perm_hash = sha256_hex(b"Permanent#2027");
        let claim = parse_resp(&handle_claim_device_id(
            &store,
            &json_req(
                "POST",
                "/api/v1/devices/claim-id",
                &format!(
                    r#"{{"device_uid":"dev-dual-pw-1","hostname":"PC-DUAL","one_time_password_hash":"{otp_hash}","permanent_password_hash":"{perm_hash}"}}"#
                ),
            ),
        ));
        let pid = claim.get_str("public_id").unwrap().to_owned();
        let dtok = claim.get_str("device_token").unwrap().to_owned();

        // Both OTP and Permanent password auto-accept independently
        for pw in ["otp123", "Permanent#2027"] {
            let r = parse_resp(&handle_request_remote_session(
                &store,
                &json_req(
                    "POST",
                    "/api/v1/sessions/request",
                    &format!(r#"{{"target_public_id":"{pid}","access_password":"{pw}"}}"#),
                ),
                &root_id,
                "root_admin",
            ));
            assert_eq!(r.get_str("state"), Some("active"));
            assert_eq!(r.get_bool("auto_accepted"), Some(true));
        }

        // Background service heartbeat with only permanent_password_hash does NOT erase OTP!
        let _ = handle_guest_heartbeat(
            &store,
            &json_req(
                "POST",
                "/api/v1/devices/guest-heartbeat",
                &format!(
                    r#"{{"device_uid":"dev-dual-pw-1","device_token":"{dtok}","permanent_password_hash":"{perm_hash}"}}"#
                ),
            ),
        );
        let r_otp = parse_resp(&handle_request_remote_session(
            &store,
            &json_req(
                "POST",
                "/api/v1/sessions/request",
                &format!(r#"{{"target_public_id":"{pid}","access_password":"otp123"}}"#),
            ),
            &root_id,
            "root_admin",
        ));
        assert_eq!(r_otp.get_bool("auto_accepted"), Some(true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_id_adopted_on_login_and_persists() {
        let (store, _root_id, dir) = test_store();
        // 1) PC claims a guest 12-digit ID
        let claim = parse_resp(&handle_claim_device_id(
            &store,
            &json_req(
                "POST",
                "/api/v1/devices/claim-id",
                r#"{"device_uid":"pc-guest-adopt-1","hostname":"Office-PC"}"#,
            ),
        ));
        let guest_pid = claim.get_str("public_id").unwrap().to_owned();
        let guest_tok = claim.get_str("device_token").unwrap().to_owned();

        // 2) Seed a brand-new user account with a different initial public_id
        let pass_hash = hash_secret("PassWord#2027").unwrap();
        {
            let mut s = store.lock().unwrap();
            let mut acc = Json::obj();
            acc.set("id", Json::from("acc-adopt-1"));
            acc.set("role", Json::from("user"));
            acc.set("full_name", Json::from("Adopt User"));
            acc.set("email", Json::from("adopt@test.com"));
            acc.set("password_hash", Json::from(pass_hash));
            acc.set("status", Json::from("active"));
            s.push("accounts", acc);

            let mut u = Json::obj();
            u.set("id", Json::from("usr-adopt-1"));
            u.set("account_id", Json::from("acc-adopt-1"));
            u.set("public_id", Json::from("999111222333"));
            u.set("admin_id", Json::from("root"));
            u.set("reseller_id", Json::from("root"));
            u.set("is_active", Json::from(true));
            s.push("users", u);
        }

        // 3) Login from that guest PC (proving ownership with device_token)
        let login_resp = parse_resp(&handle_login(
            &store,
            &json_req(
                "POST",
                "/api/v1/auth/login",
                &format!(
                    r#"{{"identifier":"adopt@test.com","password":"PassWord#2027","device_uid":"pc-guest-adopt-1","device_token":"{guest_tok}","hostname":"Office-PC"}}"#
                ),
            ),
        ));
        // The PC's guest 12-digit ID became the user's permanent ID!
        assert_eq!(login_resp.get_str("public_id"), Some(guest_pid.as_str()));

        // No duplicate guest row remains, and user-heartbeat keeps it live under the same ID
        let s = store.lock().unwrap();
        let matching_pid = s
            .array("users")
            .iter()
            .filter(|u| u.get_str("public_id") == Some(guest_pid.as_str()))
            .count();
        assert_eq!(matching_pid, 1);
        assert!(s
            .array("retired_public_ids")
            .iter()
            .any(|r| r.get_str("public_id") == Some("999111222333")));
        drop(s);

        let _ = fs::remove_dir_all(&dir);
    }
}
