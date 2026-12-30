-- =============================================================================
-- NR Remote Desktop Platform - Initial PostgreSQL Schema (v1.0)
-- Target: PostgreSQL 16+
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- -----------------------------------------------------------------------------
-- Enumerated Types
-- -----------------------------------------------------------------------------

CREATE TYPE account_role AS ENUM (
    'root_admin',
    'reseller',
    'admin',
    'user'
);

CREATE TYPE account_status AS ENUM (
    'pending_verification',
    'active',
    'disabled',
    'locked_temp',
    'locked_perm',
    'deleted'
);

CREATE TYPE verification_channel AS ENUM (
    'email',
    'phone',
    'telegram',
    'totp'
);

CREATE TYPE security_code_scope AS ENUM (
    'reseller',
    'admin',
    'user'
);

CREATE TYPE termination_policy AS ENUM (
    'graceful',
    'immediate'
);

CREATE TYPE trust_rule_type AS ENUM (
    'trusted',
    'blocked'
);

CREATE TYPE transport_mode AS ENUM (
    'p2p',
    'relay'
);

CREATE TYPE session_result AS ENUM (
    'active',
    'completed',
    'rejected',
    'failed',
    'quota_denied',
    'policy_terminated',
    'timeout'
);

CREATE TYPE relay_health_status AS ENUM (
    'online',
    'degraded',
    'offline',
    'draining'
);

-- -----------------------------------------------------------------------------
-- Utility trigger: auto-update updated_at
-- -----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- -----------------------------------------------------------------------------
-- Accounts & Authentication
-- -----------------------------------------------------------------------------

CREATE TABLE accounts (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    role                    account_role NOT NULL,
    full_name               TEXT NOT NULL,
    username                TEXT UNIQUE,
    email                   TEXT NOT NULL UNIQUE,
    email_verified_at       TIMESTAMPTZ,
    phone                   TEXT UNIQUE,
    phone_verified_at       TIMESTAMPTZ,
    telegram_handle         TEXT UNIQUE,
    telegram_chat_id        BIGINT UNIQUE,
    telegram_verified_at    TIMESTAMPTZ,
    preferred_mfa_channel   verification_channel NOT NULL DEFAULT 'email',
    password_hash           TEXT NOT NULL, -- Argon2id
    totp_enabled            BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret_enc         BYTEA,         -- AES-256-GCM encrypted
    status                  account_status NOT NULL DEFAULT 'pending_verification',
    locked_until            TIMESTAMPTZ,
    lockout_strikes         INTEGER NOT NULL DEFAULT 0,
    last_login_at           TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at              TIMESTAMPTZ,
    CONSTRAINT chk_email_lowercase CHECK (email = lower(email))
);

CREATE TRIGGER trg_accounts_updated_at
    BEFORE UPDATE ON accounts
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_accounts_role_status ON accounts (role, status);

-- Refresh token sessions (Rotation + Reuse Detection + Remote Sign-Out)
CREATE TABLE auth_sessions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id              UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    family_id               UUID NOT NULL,
    refresh_token_hash      BYTEA NOT NULL UNIQUE, -- SHA-256
    device_fingerprint_hash BYTEA,
    user_agent              TEXT,
    ip_address              INET,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at              TIMESTAMPTZ NOT NULL,
    revoked_at              TIMESTAMPTZ,
    revoke_reason           TEXT
);

CREATE INDEX idx_auth_sessions_account_active
    ON auth_sessions (account_id)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_auth_sessions_family ON auth_sessions (family_id);

-- Channel verification & pending profile contact changes
CREATE TABLE account_verifications (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    channel         verification_channel NOT NULL,
    purpose         TEXT NOT NULL, -- signup, contact_change, password_change, recovery, mfa
    pending_value   TEXT,
    code_hash       BYTEA NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    max_attempts    INTEGER NOT NULL DEFAULT 5,
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_account_verifications_lookup
    ON account_verifications (account_id, channel, purpose)
    WHERE consumed_at IS NULL;

-- Historical lockout records (anti-brute-force + anti-lockout DoS analysis)
CREATE TABLE auth_lockouts (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id          UUID REFERENCES accounts(id) ON DELETE SET NULL,
    scope_type          TEXT NOT NULL, -- account_ip, account_device, ip, account_review
    scope_key_hash      BYTEA NOT NULL,
    failed_attempts     INTEGER NOT NULL,
    locked_until        TIMESTAMPTZ NOT NULL,
    is_permanent        BOOLEAN NOT NULL DEFAULT FALSE,
    released_at         TIMESTAMPTZ,
    released_by         UUID REFERENCES accounts(id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_auth_lockouts_scope
    ON auth_lockouts (scope_type, scope_key_hash, locked_until DESC);

-- One-time TOTP recovery codes (hashed)
CREATE TABLE totp_recovery_codes (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    code_hash   BYTEA NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- Hierarchy: Root Admin -> Reseller -> Admin -> Users
-- -----------------------------------------------------------------------------

CREATE TABLE resellers (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id              UUID NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE RESTRICT,
    display_name            TEXT NOT NULL,
    max_admins              INTEGER NOT NULL CHECK (max_admins >= 0),
    max_live_users          INTEGER NOT NULL CHECK (max_live_users >= 0),
    max_concurrent_sessions INTEGER NOT NULL CHECK (max_concurrent_sessions >= 0),
    is_active               BOOLEAN NOT NULL DEFAULT TRUE,
    session_term_policy     termination_policy NOT NULL DEFAULT 'graceful',
    notes                   TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TRIGGER trg_resellers_updated_at
    BEFORE UPDATE ON resellers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE admins (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id              UUID NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE RESTRICT,
    reseller_id             UUID NOT NULL REFERENCES resellers(id) ON DELETE RESTRICT,
    display_name            TEXT NOT NULL,
    max_users               INTEGER CHECK (max_users IS NULL OR max_users >= 0),
    max_live_users          INTEGER NOT NULL CHECK (max_live_users >= 0),
    max_concurrent_sessions INTEGER NOT NULL CHECK (max_concurrent_sessions >= 0),
    allow_file_transfer     BOOLEAN NOT NULL DEFAULT TRUE,
    allow_clipboard         BOOLEAN NOT NULL DEFAULT TRUE,
    is_active               BOOLEAN NOT NULL DEFAULT TRUE,
    session_term_policy     termination_policy NOT NULL DEFAULT 'graceful',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TRIGGER trg_admins_updated_at
    BEFORE UPDATE ON admins
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_admins_reseller ON admins (reseller_id, is_active);

-- Enforce admin quotas do not exceed parent reseller capacity
CREATE OR REPLACE FUNCTION enforce_admin_quota_within_reseller()
RETURNS TRIGGER AS $$
DECLARE
    v_max_admins            INTEGER;
    v_max_live              INTEGER;
    v_max_sessions          INTEGER;
    v_used_admins           INTEGER;
    v_used_live             INTEGER;
    v_used_sessions         INTEGER;
BEGIN
    SELECT max_admins, max_live_users, max_concurrent_sessions
      INTO v_max_admins, v_max_live, v_max_sessions
      FROM resellers
     WHERE id = NEW.reseller_id
       FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Reseller % not found', NEW.reseller_id;
    END IF;

    SELECT
        COUNT(*) FILTER (WHERE is_active = TRUE),
        COALESCE(SUM(max_live_users) FILTER (WHERE is_active = TRUE), 0),
        COALESCE(SUM(max_concurrent_sessions) FILTER (WHERE is_active = TRUE), 0)
      INTO v_used_admins, v_used_live, v_used_sessions
      FROM admins
     WHERE reseller_id = NEW.reseller_id
       AND (TG_OP = 'INSERT' OR id <> NEW.id);

    IF NEW.is_active THEN
        IF v_used_admins + 1 > v_max_admins THEN
            RAISE EXCEPTION 'QUOTA_ADMIN_LIMIT_REACHED';
        END IF;
        IF v_used_live + NEW.max_live_users > v_max_live THEN
            RAISE EXCEPTION 'QUOTA_LIVE_LIMIT_REACHED';
        END IF;
        IF v_used_sessions + NEW.max_concurrent_sessions > v_max_sessions THEN
            RAISE EXCEPTION 'QUOTA_SESSION_LIMIT_REACHED';
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_enforce_admin_quota
    BEFORE INSERT OR UPDATE ON admins
    FOR EACH ROW EXECUTE FUNCTION enforce_admin_quota_within_reseller();

-- Prevent lowering reseller capacity below sum of active admins
CREATE OR REPLACE FUNCTION enforce_reseller_quota_floor()
RETURNS TRIGGER AS $$
DECLARE
    v_used_admins   INTEGER;
    v_used_live     INTEGER;
    v_used_sessions INTEGER;
BEGIN
    SELECT
        COUNT(*) FILTER (WHERE is_active = TRUE),
        COALESCE(SUM(max_live_users) FILTER (WHERE is_active = TRUE), 0),
        COALESCE(SUM(max_concurrent_sessions) FILTER (WHERE is_active = TRUE), 0)
      INTO v_used_admins, v_used_live, v_used_sessions
      FROM admins
     WHERE reseller_id = NEW.id;

    IF NEW.max_admins < v_used_admins THEN
        RAISE EXCEPTION 'RESELLER_MAX_ADMINS_BELOW_ALLOCATED';
    END IF;
    IF NEW.max_live_users < v_used_live THEN
        RAISE EXCEPTION 'RESELLER_MAX_LIVE_BELOW_ALLOCATED';
    END IF;
    IF NEW.max_concurrent_sessions < v_used_sessions THEN
        RAISE EXCEPTION 'RESELLER_MAX_SESSIONS_BELOW_ALLOCATED';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_enforce_reseller_floor
    BEFORE UPDATE ON resellers
    FOR EACH ROW EXECUTE FUNCTION enforce_reseller_quota_floor();

-- Users with permanent, non-reusable 12-digit public ID
CREATE TABLE users (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id          UUID NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE RESTRICT,
    public_id           CHAR(12) NOT NULL UNIQUE,
    admin_id            UUID NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
    reseller_id         UUID NOT NULL REFERENCES resellers(id) ON DELETE RESTRICT,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    last_activity_at    TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_public_id_digits CHECK (public_id ~ '^[1-9][0-9]{11}$')
);

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_users_admin ON users (admin_id, is_active);
CREATE INDEX idx_users_reseller ON users (reseller_id, is_active);

-- Permanently retired 12-digit IDs (never reassigned)
CREATE TABLE retired_public_ids (
    public_id       CHAR(12) PRIMARY KEY,
    original_user   UUID,
    retired_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_retired_id_digits CHECK (public_id ~ '^[1-9][0-9]{11}$')
);

-- Guard to prevent allocating a retired 12-digit ID
CREATE OR REPLACE FUNCTION prevent_reusing_retired_public_id()
RETURNS TRIGGER AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM retired_public_ids WHERE public_id = NEW.public_id) THEN
        RAISE EXCEPTION 'PUBLIC_ID_ALREADY_RETIRED';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_prevent_retired_id_reuse
    BEFORE INSERT OR UPDATE OF public_id ON users
    FOR EACH ROW EXECUTE FUNCTION prevent_reusing_retired_public_id();

-- Hierarchical security codes (strictly separated from E2EE keys)
CREATE TABLE security_codes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scope           security_code_scope NOT NULL,
    reseller_id     UUID REFERENCES resellers(id) ON DELETE CASCADE,
    admin_id        UUID REFERENCES admins(id) ON DELETE CASCADE,
    user_id         UUID REFERENCES users(id) ON DELETE CASCADE,
    label           TEXT,
    code_prefix     TEXT NOT NULL,     -- Non-sensitive prefix for UI display
    code_hash       TEXT NOT NULL,     -- Argon2id or HMAC-SHA256 w/ server pepper
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_by      UUID REFERENCES accounts(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_security_code_owner CHECK (
        (scope = 'reseller' AND reseller_id IS NOT NULL AND admin_id IS NULL AND user_id IS NULL) OR
        (scope = 'admin'    AND admin_id IS NOT NULL AND user_id IS NULL) OR
        (scope = 'user'     AND user_id IS NOT NULL)
    )
);

CREATE INDEX idx_security_codes_lookup ON security_codes (scope, is_active, code_prefix);

-- -----------------------------------------------------------------------------
-- Devices, Unattended Access & Security Policies
-- -----------------------------------------------------------------------------

CREATE TABLE devices (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_uid                  TEXT NOT NULL,        -- Stable client-generated UID
    display_name                TEXT NOT NULL,
    os_name                     TEXT NOT NULL,
    os_version                  TEXT,
    client_version              TEXT,
    public_key_ed25519          BYTEA NOT NULL,       -- Device identity key (not security code)
    unattended_enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    unattended_verifier_hash    TEXT,                 -- Optional verifier; secret stays local via DPAPI
    unattended_updated_at       TIMESTAMPTZ,
    last_seen_at                TIMESTAMPTZ,
    last_ip                     INET,
    is_revoked                  BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at                  TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, device_uid)
);

CREATE TRIGGER trg_devices_updated_at
    BEFORE UPDATE ON devices
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_devices_user ON devices (user_id) WHERE is_revoked = FALSE;

-- Trusted / blocked peer list per user
CREATE TABLE user_trust_rules (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    peer_public_id      CHAR(12) NOT NULL,
    rule_type           trust_rule_type NOT NULL,
    note                TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, peer_public_id)
);

-- Allowed connection hours (local timezone per user)
CREATE TABLE user_access_windows (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    day_of_week     SMALLINT NOT NULL CHECK (day_of_week BETWEEN 0 AND 6), -- 0 = Sunday
    start_time      TIME NOT NULL,
    end_time        TIME NOT NULL,
    timezone        TEXT NOT NULL DEFAULT 'Asia/Tehran',
    is_enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_window_range CHECK (start_time < end_time)
);

-- -----------------------------------------------------------------------------
-- Relay Infrastructure & Remote Sessions
-- -----------------------------------------------------------------------------

CREATE TABLE relay_nodes (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_code           TEXT NOT NULL UNIQUE,   -- e.g. eu-fra-01
    region              TEXT NOT NULL,
    public_host         TEXT NOT NULL,
    udp_port            INTEGER NOT NULL DEFAULT 443,
    tcp_port            INTEGER NOT NULL DEFAULT 443,
    max_sessions        INTEGER NOT NULL DEFAULT 1000,
    max_bandwidth_mbps  INTEGER NOT NULL DEFAULT 1000,
    status              relay_health_status NOT NULL DEFAULT 'offline',
    cpu_pct             REAL,
    ram_pct             REAL,
    active_sessions     INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_at   TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TRIGGER trg_relay_nodes_updated_at
    BEFORE UPDATE ON relay_nodes
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE remote_sessions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    supporter_user_id       UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    supportee_user_id       UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    supportee_device_id     UUID NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    reseller_id             UUID NOT NULL REFERENCES resellers(id) ON DELETE RESTRICT,
    admin_id                UUID NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
    is_unattended           BOOLEAN NOT NULL DEFAULT FALSE,
    transport_mode          transport_mode,
    relay_node_id           UUID REFERENCES relay_nodes(id) ON DELETE SET NULL,
    granted_permissions     JSONB NOT NULL DEFAULT '{}'::jsonb,
    result                  session_result NOT NULL DEFAULT 'active',
    started_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at                TIMESTAMPTZ,
    duration_sec            INTEGER,
    avg_rtt_ms              REAL,
    avg_jitter_ms           REAL,
    avg_packet_loss_pct     REAL,
    avg_fps                 REAL,
    bytes_up                BIGINT NOT NULL DEFAULT 0,
    bytes_down              BIGINT NOT NULL DEFAULT 0,
    end_reason              TEXT,
    net_diag_summary        JSONB
);

CREATE INDEX idx_remote_sessions_started ON remote_sessions (started_at DESC);
CREATE INDEX idx_remote_sessions_reseller ON remote_sessions (reseller_id, started_at DESC);
CREATE INDEX idx_remote_sessions_admin ON remote_sessions (admin_id, started_at DESC);
CREATE INDEX idx_remote_sessions_supportee ON remote_sessions (supportee_user_id, started_at DESC);
CREATE INDEX idx_remote_sessions_supporter ON remote_sessions (supporter_user_id, started_at DESC);

-- -----------------------------------------------------------------------------
-- Audit Logs (Append-Only — never store passwords, keys, or tokens)
-- -----------------------------------------------------------------------------

CREATE TABLE audit_logs (
    id              BIGSERIAL PRIMARY KEY,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_id        UUID REFERENCES accounts(id) ON DELETE SET NULL,
    actor_role      account_role,
    reseller_id     UUID REFERENCES resellers(id) ON DELETE SET NULL,
    admin_id        UUID REFERENCES admins(id) ON DELETE SET NULL,
    action          TEXT NOT NULL,          -- e.g. reseller.quota_updated, auth.lockout
    target_type     TEXT,
    target_id       TEXT,
    ip_address      INET,
    request_id      TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_audit_logs_time ON audit_logs (occurred_at DESC);
CREATE INDEX idx_audit_logs_actor ON audit_logs (actor_id, occurred_at DESC);
CREATE INDEX idx_audit_logs_reseller ON audit_logs (reseller_id, occurred_at DESC);

-- -----------------------------------------------------------------------------
-- Client Releases (Auto-Update + Rollback) & System Settings
-- -----------------------------------------------------------------------------

CREATE TABLE app_releases (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    platform            TEXT NOT NULL,      -- windows-x64
    channel             TEXT NOT NULL DEFAULT 'stable',
    version             TEXT NOT NULL,
    download_url        TEXT NOT NULL,
    sha256_hex          CHAR(64) NOT NULL,
    ed25519_signature   TEXT NOT NULL,      -- Signed offline
    release_notes       TEXT,
    is_mandatory        BOOLEAN NOT NULL DEFAULT FALSE,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    published_by        UUID REFERENCES accounts(id) ON DELETE SET NULL,
    published_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (platform, channel, version)
);

CREATE TABLE system_settings (
    key             TEXT PRIMARY KEY,
    value           JSONB NOT NULL,
    updated_by      UUID REFERENCES accounts(id) ON DELETE SET NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Seed essential baseline settings
INSERT INTO system_settings (key, value) VALUES
    ('client.min_supported_version', '{"windows-x64": "0.1.0"}'::jsonb),
    ('auth.lockout_policy', '{"max_attempts": 3, "lock_duration_minutes": 180, "non_leaking_errors": true}'::jsonb),
    ('transfer.max_file_size_bytes', '536870912'::jsonb),
    ('relay.preferred_regions', '["eu-fra", "tr-ist", "ir-thr"]'::jsonb)
ON CONFLICT (key) DO NOTHING;
