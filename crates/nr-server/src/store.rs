//! Persistent atomic store mirroring `db/migrations/0001_init.sql`.
//!
//! Writes atomically via temp file + rename so crashes never corrupt state.
//! Production Linux installs also deploy PostgreSQL 16 + Redis 7 via `scripts/install-server.sh`.

use nr_core::now_unix_secs;
use nr_crypto::encoding::hex_encode;
use nr_crypto::password::hash_secret;
use nr_crypto::rand::{random_bytes, random_uuid_v4};
use nr_crypto::sha256::sha256;
use nr_proto::json::{self, Json};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// In-memory live remote session state (consent, latest screen frame, and input queue).
/// Kept out of `store.json` so high-frequency streaming never hits disk.
pub struct LiveSession {
    pub session_id: String,
    pub target_public_id: String,
    pub target_ip: String,
    pub from_label: String,
    pub quality: String,
    pub protocol: String, // "video_stream" | "vnc_frame" | "rdp"
    pub supporter_token: String,
    pub supportee_token: String,
    pub p2p_key_hex: String,
    pub supporter_candidates: Vec<String>,
    pub supportee_candidates: Vec<String>,
    pub supporter_mode: String,
    pub supportee_mode: String,
    pub supporter_rtt_ms: u32,
    pub supportee_rtt_ms: u32,
    pub state: String, // "pending" | "active" | "rejected" | "ended"
    pub created_at: u64,
    pub updated_at: u64,
    pub frame_seq: u64,
    pub frame_width: u32,
    pub frame_height: u32,
    pub frame_content_type: String,
    pub frame_bytes: Vec<u8>,
    pub input_queue: VecDeque<Json>,
    pub tunnel_to_host: VecDeque<Json>,
    pub tunnel_to_viewer: VecDeque<Json>,
}

#[derive(Default)]
pub struct SessionHub {
    pub sessions: HashMap<String, LiveSession>,
    /// In-memory SHA-256 hex hash of each peer's current One-Time (variable) password.
    pub peer_otp_hashes: HashMap<String, String>,
    /// In-memory SHA-256 hex hash of each peer's Permanent (unattended / pre-login) password.
    pub peer_perm_hashes: HashMap<String, String>,
}

impl SessionHub {
    fn is_valid_sha256_hex(raw: &str) -> Option<String> {
        let h = raw.trim().to_ascii_lowercase();
        if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
            Some(h)
        } else {
            None
        }
    }

    /// Update one-time and/or permanent password hashes for a peer.
    /// Empty string leaves the existing hash untouched (so background service won't erase
    /// the GUI's variable OTP and the GUI won't erase a saved permanent password unless `clear_perm` is set).
    pub fn set_peer_password_hashes(
        &mut self,
        public_id: &str,
        otp_hash: &str,
        perm_hash: &str,
        clear_perm: bool,
    ) {
        if public_id.is_empty() {
            return;
        }
        if let Some(h) = Self::is_valid_sha256_hex(otp_hash) {
            self.peer_otp_hashes.insert(public_id.to_owned(), h);
        }
        if clear_perm {
            self.peer_perm_hashes.remove(public_id);
        } else if let Some(h) = Self::is_valid_sha256_hex(perm_hash) {
            self.peer_perm_hashes.insert(public_id.to_owned(), h);
        }
    }

    pub fn verify_peer_password(&self, public_id: &str, raw_password: &str) -> bool {
        if raw_password.is_empty() {
            return false;
        }
        let got = nr_crypto::sha256::sha256_hex(raw_password.as_bytes());
        let ok_perm = self
            .peer_perm_hashes
            .get(public_id)
            .map(|stored| nr_crypto::constant_time_eq(stored.as_bytes(), got.as_bytes()))
            .unwrap_or(false);
        let ok_otp = self
            .peer_otp_hashes
            .get(public_id)
            .map(|stored| nr_crypto::constant_time_eq(stored.as_bytes(), got.as_bytes()))
            .unwrap_or(false);
        ok_perm || ok_otp
    }

    pub fn prune_stale(&mut self, now: u64) {
        self.sessions.retain(|_, s| {
            let max_age = if s.state == "active" { 300 } else { 120 };
            now.saturating_sub(s.updated_at) <= max_age
        });
    }

    pub fn pending_for_public_id(&self, public_id: &str) -> Vec<Json> {
        self.sessions
            .values()
            .filter(|s| {
                s.target_public_id == public_id
                    && (s.state == "pending" || (s.state == "active" && s.frame_seq == 0))
            })
            .map(|s| {
                let mut o = Json::obj();
                o.set("session_id", Json::from(s.session_id.clone()));
                o.set("supportee_token", Json::from(s.supportee_token.clone()));
                o.set("from_label", Json::from(s.from_label.clone()));
                o.set("quality", Json::from(s.quality.clone()));
                o.set("protocol", Json::from(s.protocol.clone()));
                o.set("auto_accepted", Json::from(s.state == "active"));
                o.set("created_at", Json::from(s.created_at));
                o
            })
            .collect()
    }
}

#[derive(Clone)]
pub struct Store {
    pub path: PathBuf,
    pub releases_dir: PathBuf,
    pub jwt_secret: Vec<u8>,
    pub ticket_secret: Vec<u8>,
    pub data: Json,
    pub hub: Arc<Mutex<SessionHub>>,
}

impl Store {
    pub fn load_or_init(data_dir: &Path, ticket_secret_override: Option<String>) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {e}"))?;
        let releases_dir = data_dir.join("releases");
        fs::create_dir_all(&releases_dir).map_err(|e| format!("create releases dir: {e}"))?;
        let path = data_dir.join("store.json");

        let mut data = if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| format!("read store: {e}"))?;
            json::parse(&raw).map_err(|e| format!("parse store: {e}"))?
        } else {
            Self::default_data()?
        };

        ensure_collection(&mut data, "accounts");
        ensure_collection(&mut data, "auth_sessions");
        ensure_collection(&mut data, "verifications");
        ensure_collection(&mut data, "lockouts");
        ensure_collection(&mut data, "resellers");
        ensure_collection(&mut data, "admins");
        ensure_collection(&mut data, "users");
        ensure_collection(&mut data, "retired_public_ids");
        ensure_collection(&mut data, "security_codes");
        ensure_collection(&mut data, "devices");
        ensure_collection(&mut data, "trust_rules");
        ensure_collection(&mut data, "access_windows");
        ensure_collection(&mut data, "relays");
        ensure_collection(&mut data, "remote_sessions");
        ensure_collection(&mut data, "audit_logs");
        ensure_collection(&mut data, "releases");

        if data.get("settings").is_none() {
            let mut s = Json::obj();
            s.set("min_supported_version_windows", Json::from("0.1.0"));
            s.set("lockout_max_attempts", Json::from(3u32));
            s.set("lockout_duration_seconds", Json::from(10_800u64));
            s.set("max_file_size_bytes", Json::from(536_870_912u64));
            s.set("server_version", Json::from(env!("CARGO_PKG_VERSION")));
            data.set("settings", s);
        }

        let jwt_secret = match data.get_str("_jwt_secret_hex") {
            Some(hex) => nr_crypto::encoding::hex_decode(hex).unwrap_or_else(|_| gen_secret()),
            None => {
                let s = gen_secret();
                data.set("_jwt_secret_hex", Json::from(hex_encode(&s)));
                s
            }
        };

        let ticket_secret = if let Some(ov) = ticket_secret_override {
            ov.into_bytes()
        } else {
            match data.get_str("_ticket_secret_hex") {
                Some(hex) => nr_crypto::encoding::hex_decode(hex).unwrap_or_else(|_| gen_secret()),
                None => {
                    let s = gen_secret();
                    data.set("_ticket_secret_hex", Json::from(hex_encode(&s)));
                    s
                }
            }
        };

        let mut store = Self {
            path,
            releases_dir,
            jwt_secret,
            ticket_secret,
            data,
            hub: Arc::new(Mutex::new(SessionHub::default())),
        };
        store.ensure_root_admin()?;
        store.save()?;
        Ok(store)
    }

    fn default_data() -> Result<Json, String> {
        Ok(Json::obj())
    }

    fn ensure_root_admin(&mut self) -> Result<(), String> {
        let has_root = self
            .array("accounts")
            .iter()
            .any(|a| a.get_str("role") == Some("root_admin"));
        if has_root {
            return Ok(());
        }
        let email = std::env::var("NR_ROOT_EMAIL")
            .unwrap_or_else(|_| "root@nr.local".to_owned())
            .to_lowercase();
        let password = std::env::var("NR_ROOT_PASSWORD")
            .unwrap_or_else(|_| "NR-Root-ChangeMe-2026!".to_owned());
        let pass_hash = hash_secret(&password).map_err(|e| e.to_string())?;
        let now = now_unix_secs();

        let mut acc = Json::obj();
        acc.set("id", Json::from(random_uuid_v4()));
        acc.set("role", Json::from("root_admin"));
        acc.set("full_name", Json::from("مدیر ارشد سامانه"));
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
        self.push("accounts", acc);

        eprintln!("[nr-server] Seeded Root Admin account: {email}");
        if std::env::var("NR_ROOT_PASSWORD").is_err() {
            eprintln!("[nr-server] Initial password: {password} (change immediately via profile/API!)");
        }
        Ok(())
    }

    pub fn save(&self) -> Result<(), String> {
        let tmp = self.path.with_extension("json.tmp");
        let content = self.data.to_json_string();
        fs::write(&tmp, content.as_bytes()).map_err(|e| format!("write temp store: {e}"))?;
        if self.path.exists() {
            let _ = fs::remove_file(&self.path);
        }
        fs::rename(&tmp, &self.path).map_err(|e| format!("commit store: {e}"))?;
        Ok(())
    }

    pub fn array(&self, key: &str) -> &[Json] {
        self.data
            .get(key)
            .and_then(Json::as_array)
            .unwrap_or(&[])
    }

    pub fn array_mut(&mut self, key: &str) -> &mut Vec<Json> {
        if let Json::Object(map) = &mut self.data {
            let entry = map
                .entry(key.to_owned())
                .or_insert_with(|| Json::Array(Vec::new()));
            if let Json::Array(vec) = entry {
                return vec;
            }
        }
        unreachable!("collection ensured")
    }

    pub fn push(&mut self, key: &str, item: Json) {
        self.array_mut(key).push(item);
    }

    pub fn find_account_by_email(&self, email_lower: &str) -> Option<&Json> {
        let target = email_lower.trim().to_lowercase();
        if target.is_empty() {
            return None;
        }
        self.array("accounts").iter().find(|a| {
            a.get_str("email")
                .map(|e| e.trim().to_lowercase() == target)
                .unwrap_or(false)
        })
    }

    /// Global email uniqueness check across accounts, resellers, and admins.
    pub fn is_email_taken(&self, email: &str) -> bool {
        let target = email.trim().to_lowercase();
        if target.is_empty() {
            return false;
        }
        let matches_email = |item: &Json| {
            item.get_str("email")
                .map(|e| e.trim().to_lowercase() == target)
                .unwrap_or(false)
        };
        self.array("accounts").iter().any(matches_email)
            || self.array("resellers").iter().any(matches_email)
            || self.array("admins").iter().any(matches_email)
    }

    pub fn find_account_by_id(&self, id: &str) -> Option<&Json> {
        self.array("accounts")
            .iter()
            .find(|a| a.get_str("id") == Some(id))
    }

    pub fn find_account_mut(&mut self, id: &str) -> Option<&mut Json> {
        self.array_mut("accounts")
            .iter_mut()
            .find(|a| a.get_str("id") == Some(id))
    }

    /// Generates a unique, permanent 12-digit public ID never present in `users` or `retired_public_ids`.
    pub fn allocate_public_id(&self) -> Result<String, String> {
        let mut used = BTreeSet::new();
        for u in self.array("users") {
            if let Some(pid) = u.get_str("public_id") {
                used.insert(pid.to_owned());
            }
        }
        for r in self.array("retired_public_ids") {
            if let Some(pid) = r.get_str("public_id") {
                used.insert(pid.to_owned());
            }
        }
        for _ in 0..10_000 {
            let bytes = random_bytes(8).map_err(|e| e.to_string())?;
            let n = u64::from_be_bytes(bytes.try_into().unwrap());
            let id = 100_000_000_000u64 + (n % 900_000_000_000u64);
            let s = id.to_string();
            if !used.contains(&s) {
                return Ok(s);
            }
        }
        Err("could not allocate unique 12-digit ID".to_owned())
    }

    pub fn audit(&mut self, actor_id: Option<&str>, actor_role: &str, action: &str, target: &str, ip: &str, meta: Json) {
        let mut entry = Json::obj();
        entry.set("id", Json::from(random_uuid_v4()));
        entry.set("occurred_at", Json::from(now_unix_secs()));
        entry.set("actor_id", Json::from(actor_id.unwrap_or("")));
        entry.set("actor_role", Json::from(actor_role));
        entry.set("action", Json::from(action));
        entry.set("target", Json::from(target));
        entry.set("ip", Json::from(ip));
        entry.set("metadata", meta);
        self.push("audit_logs", entry);
        // Keep bounded memory footprint in file mode
        let logs = self.array_mut("audit_logs");
        if logs.len() > 5_000 {
            let excess = logs.len() - 5_000;
            logs.drain(0..excess);
        }
    }

    pub fn list_active_bans(&self, now: u64) -> Vec<Json> {
        self.array("lockouts")
            .iter()
            .filter(|l| {
                !l.get_bool("released").unwrap_or(false)
                    && (l.get_bool("is_permanent").unwrap_or(false)
                        || l.get_u64("locked_until").unwrap_or(0) > now)
            })
            .cloned()
            .collect()
    }

    /// Releases lockouts matching `id`, `ip`, `identifier` (email), `scope_key`, or `"all"`.
    /// Returns the number of released entries.
    pub fn unban_target(&mut self, target: &str) -> usize {
        let t = target.trim();
        let tl = t.to_lowercase();
        let unban_all = tl == "all" || tl == "*";
        let mut released_count = 0usize;
        let mut affected_accounts: Vec<String> = Vec::new();
        for l in self.array_mut("lockouts") {
            if l.get_bool("released").unwrap_or(false) {
                continue;
            }
            let matched = unban_all
                || l.get_str("id") == Some(t)
                || l.get_str("ip").map(|x| x == t).unwrap_or(false)
                || l.get_str("scope_key") == Some(t)
                || l.get_str("identifier")
                    .map(|x| !x.is_empty() && x.trim().to_lowercase() == tl)
                    .unwrap_or(false);
            if matched {
                l.set("released", Json::from(true));
                l.set("locked_until", Json::from(0u64));
                l.set("is_permanent", Json::from(false));
                l.set("failed_attempts", Json::from(0u32));
                if let Some(aid) = l.get_str("account_id").filter(|x| !x.is_empty()) {
                    affected_accounts.push(aid.to_owned());
                }
                released_count += 1;
            }
        }
        for aid in affected_accounts {
            if let Some(acc) = self.find_account_mut(&aid) {
                acc.set("lockout_strikes", Json::from(0u32));
                if acc.get_str("status") == Some("locked") {
                    acc.set("status", Json::from("active"));
                }
            }
        }
        released_count
    }

    pub fn hash_key(raw: &str) -> String {
        hex_encode(&sha256(raw.as_bytes()))
    }

    pub fn reseller_usage(&self, reseller_id: &str) -> (u32, u32, u32) {
        let mut admins = 0u32;
        let mut alloc_live = 0u32;
        let mut alloc_sess = 0u32;
        for a in self.array("admins") {
            if a.get_str("reseller_id") == Some(reseller_id)
                && a.get_bool("is_active").unwrap_or(false)
            {
                admins += 1;
                alloc_live += a.get_u32("max_live_users").unwrap_or(0);
                alloc_sess += a.get_u32("max_concurrent_sessions").unwrap_or(0);
            }
        }
        (admins, alloc_live, alloc_sess)
    }

    /// Resolves a reseller by `"root"`, exact UUID `id`, case-insensitive `display_name`, or `email`.
    /// Returns `Ok(None)` when `raw` refers to `"root"`.
    pub fn resolve_reseller_ref(&self, raw: &str) -> Result<Option<Json>, &'static str> {
        resolve_named_ref(self.array("resellers"), raw)
    }

    /// Resolves an admin by `"root"`, exact UUID `id`, case-insensitive `display_name`, or `email`.
    /// Returns `Ok(None)` when `raw` refers to `"root"`.
    pub fn resolve_admin_ref(&self, raw: &str) -> Result<Option<Json>, &'static str> {
        resolve_named_ref(self.array("admins"), raw)
    }

    /// Checks whether a display name is already taken (case-insensitive) in a collection.
    pub fn has_display_name(&self, collection: &str, name: &str, exclude_id: Option<&str>) -> bool {
        let target = name.trim().to_lowercase();
        self.array(collection).iter().any(|item| {
            if let Some(ex) = exclude_id {
                if item.get_str("id") == Some(ex) {
                    return false;
                }
            }
            item.get_str("display_name")
                .map(|n| n.trim().to_lowercase() == target)
                .unwrap_or(false)
        })
    }

    pub fn find_security_code_owner(&self, scope: &str, raw_code: &str) -> Option<String> {
        for c in self.array("security_codes") {
            if c.get_str("scope") == Some(scope) && c.get_bool("is_active").unwrap_or(false) {
                if let Some(h) = c.get_str("code_hash") {
                    if nr_crypto::password::verify_secret(raw_code, h) {
                        return c.get_str("owner_id").map(|s| s.to_owned());
                    }
                }
            }
        }
        None
    }

    /// Generates a random security code string and its PBKDF2 hash WITHOUT holding the store lock.
    pub fn generate_security_code(scope: &str) -> Result<(String, String), String> {
        let raw = random_bytes(10).map_err(|e| e.to_string())?;
        let prefix = match scope {
            "reseller" => "NR-R",
            "admin" => "NR-A",
            _ => "NR-U",
        };
        let plain = format!("{prefix}-{}", hex_encode(&raw).to_uppercase());
        let code_hash = hash_secret(&plain).map_err(|e| e.to_string())?;
        Ok((plain, code_hash))
    }

    pub fn insert_security_code_hashed(&mut self, scope: &str, owner_id: &str, plain: &str, code_hash: String) {
        for c in self.array_mut("security_codes") {
            if c.get_str("scope") == Some(scope) && c.get_str("owner_id") == Some(owner_id) {
                c.set("is_active", Json::from(false));
            }
        }
        let mut entry = Json::obj();
        entry.set("id", Json::from(random_uuid_v4()));
        entry.set("scope", Json::from(scope));
        entry.set("owner_id", Json::from(owner_id));
        entry.set("prefix", Json::from(&plain[..plain.len().min(8)]));
        entry.set("code_hash", Json::from(code_hash));
        entry.set("is_active", Json::from(true));
        entry.set("created_at", Json::from(now_unix_secs()));
        self.push("security_codes", entry);
    }

    pub fn create_security_code(&mut self, scope: &str, owner_id: &str) -> Result<String, String> {
        let (plain, code_hash) = Self::generate_security_code(scope)?;
        self.insert_security_code_hashed(scope, owner_id, &plain, code_hash);
        Ok(plain)
    }

    pub fn sanitize_account(acc: &Json) -> Json {
        let mut out = Json::obj();
        for k in [
            "id",
            "role",
            "full_name",
            "email",
            "email_verified",
            "phone",
            "phone_verified",
            "telegram",
            "telegram_verified",
            "preferred_mfa_channel",
            "totp_enabled",
            "status",
            "created_at",
            "last_login_at",
        ] {
            if let Some(v) = acc.get(k) {
                out.set(k, v.clone());
            }
        }
        out
    }

    pub fn issue_tokens(&mut self, account_id: &str, role: &str, ip: &str, device_fp: &str) -> Result<Json, String> {
        let now = now_unix_secs();
        let exp = now + 900; // 15m access token
        let mut claims = Json::obj();
        claims.set("sub", Json::from(account_id));
        claims.set("role", Json::from(role));
        claims.set("iat", Json::from(now));
        claims.set("exp", Json::from(exp));
        claims.set("jti", Json::from(random_uuid_v4()));
        let access_token = nr_crypto::jwt::sign_token(&self.jwt_secret, &claims.to_json_string());

        let refresh_plain = hex_encode(&random_bytes(32).map_err(|e| e.to_string())?);
        let refresh_hash = Self::hash_key(&refresh_plain);
        let family_id = random_uuid_v4();

        let mut sess = Json::obj();
        sess.set("id", Json::from(random_uuid_v4()));
        sess.set("account_id", Json::from(account_id));
        sess.set("family_id", Json::from(family_id));
        sess.set("refresh_hash", Json::from(refresh_hash));
        sess.set("device_fp", Json::from(device_fp));
        sess.set("ip", Json::from(ip));
        sess.set("created_at", Json::from(now));
        sess.set("last_seen_at", Json::from(now));
        sess.set("expires_at", Json::from(now + 30 * 86_400));
        sess.set("revoked", Json::from(false));
        self.push("auth_sessions", sess);

        let mut out = Json::obj();
        out.set("access_token", Json::from(access_token));
        out.set("refresh_token", Json::from(refresh_plain));
        out.set("expires_in", Json::from(900u32));
        out.set("token_type", Json::from("Bearer"));
        Ok(out)
    }

    pub fn verify_access_token(&self, token: &str) -> Option<(String, String)> {
        let payload = nr_crypto::jwt::verify_token(&self.jwt_secret, token).ok()?;
        let json = json::parse(&payload).ok()?;
        let exp = json.get_u64("exp")?;
        if now_unix_secs() > exp {
            return None;
        }
        let sub = json.get_str("sub")?.to_owned();
        let role = json.get_str("role")?.to_owned();
        let acc = self.find_account_by_id(&sub)?;
        if acc.get_str("status") != Some("active") {
            return None;
        }
        Some((sub, role))
    }

    pub fn live_counts_map(&self) -> BTreeMap<String, u32> {
        let mut counts = BTreeMap::new();
        let now = now_unix_secs();
        for d in self.array("devices") {
            if let Some(seen) = d.get_u64("last_seen_at") {
                if now.saturating_sub(seen) <= 60 {
                    if let Some(uid) = d.get_str("user_id") {
                        *counts.entry(uid.to_owned()).or_insert(0) += 1;
                    }
                }
            }
        }
        counts
    }
}

fn resolve_named_ref(items: &[Json], raw: &str) -> Result<Option<Json>, &'static str> {
    let q = raw.trim();
    if q.is_empty() {
        return Err("empty");
    }
    if q.eq_ignore_ascii_case("root") {
        return Ok(None);
    }
    if let Some(exact) = items.iter().find(|it| it.get_str("id") == Some(q)) {
        return Ok(Some(exact.clone()));
    }
    let ql = q.to_lowercase();
    let email_matches: Vec<&Json> = items
        .iter()
        .filter(|it| {
            it.get_str("email")
                .map(|e| e.trim().to_lowercase() == ql)
                .unwrap_or(false)
        })
        .collect();
    if email_matches.len() == 1 {
        return Ok(Some(email_matches[0].clone()));
    }
    if email_matches.len() > 1 {
        return Err("ambiguous");
    }
    let name_matches: Vec<&Json> = items
        .iter()
        .filter(|it| {
            it.get_str("display_name")
                .map(|n| n.trim().to_lowercase() == ql)
                .unwrap_or(false)
        })
        .collect();
    match name_matches.len() {
        1 => Ok(Some(name_matches[0].clone())),
        n if n > 1 => Err("ambiguous"),
        _ => Err("not_found"),
    }
}

fn ensure_collection(root: &mut Json, name: &str) {
    if root.get(name).is_none() {
        root.set(name, Json::Array(Vec::new()));
    }
}

fn gen_secret() -> Vec<u8> {
    random_bytes(32).unwrap_or_else(|_| b"fallback-dev-only-secret-0123456".to_vec())
}
