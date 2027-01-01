//! Shared domain logic, HTTP/1.1 helpers, RFC 6455 WebSocket codec, and SemVer comparison.

pub mod http;
pub mod p2p;
pub mod stun;
pub mod win_service;
pub mod ws;

use nr_proto::QualityPreset;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaError {
    ResellerAdminLimit,
    AdminLiveLimit,
    ResellerLiveLimit,
    AdminSessionLimit,
    ResellerSessionLimit,
    InactiveAccount,
}

impl fmt::Display for QuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResellerAdminLimit => write!(f, "QUOTA_ADMIN_LIMIT_REACHED"),
            Self::AdminLiveLimit | Self::ResellerLiveLimit => write!(f, "QUOTA_LIVE_LIMIT_REACHED"),
            Self::AdminSessionLimit | Self::ResellerSessionLimit => {
                write!(f, "QUOTA_SESSION_LIMIT_REACHED")
            }
            Self::InactiveAccount => write!(f, "ACCOUNT_INACTIVE"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaSnapshot {
    pub is_active: bool,
    pub used: u32,
    pub limit: u32,
}

pub fn check_live_quota(admin: &QuotaSnapshot, reseller: &QuotaSnapshot) -> Result<(), QuotaError> {
    if !admin.is_active || !reseller.is_active {
        return Err(QuotaError::InactiveAccount);
    }
    if admin.used >= admin.limit {
        return Err(QuotaError::AdminLiveLimit);
    }
    if reseller.used >= reseller.limit {
        return Err(QuotaError::ResellerLiveLimit);
    }
    Ok(())
}

pub fn check_session_quota(
    admin: &QuotaSnapshot,
    reseller: &QuotaSnapshot,
) -> Result<(), QuotaError> {
    if !admin.is_active || !reseller.is_active {
        return Err(QuotaError::InactiveAccount);
    }
    if admin.used >= admin.limit {
        return Err(QuotaError::AdminSessionLimit);
    }
    if reseller.used >= reseller.limit {
        return Err(QuotaError::ResellerSessionLimit);
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct NetworkMetrics {
    pub rtt_ms: f32,
    pub jitter_ms: f32,
    pub packet_loss_pct: f32,
    pub estimated_bps: u64,
    pub encode_time_ms: f32,
    pub cpu_pct: f32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodingTarget {
    pub target_fps: u32,
    pub target_bitrate_kbps: u32,
    pub scale_percent: u32,
}

pub fn recommend_encoding_target(preset: QualityPreset, m: &NetworkMetrics) -> EncodingTarget {
    let (base_fps, base_kbps, base_scale) = match preset {
        QualityPreset::SpeedPriority => (60, 2_000, 75),
        QualityPreset::Balanced => (30, 4_000, 100),
        QualityPreset::QualityPriority => (30, 8_000, 100),
    };

    let congested = m.packet_loss_pct > 3.0 || m.rtt_ms > 180.0 || m.jitter_ms > 40.0;
    let cpu_limited = m.cpu_pct > 85.0 || m.encode_time_ms > (1000.0 / base_fps as f32) * 0.85;

    let mut fps = base_fps;
    let mut kbps = base_kbps;
    let mut scale = base_scale;

    if congested {
        fps = fps.min(20);
        kbps = (kbps * 60) / 100;
        scale = scale.min(75);
    }
    if cpu_limited {
        fps = fps.min(24);
        scale = scale.min(75);
    }
    if m.estimated_bps > 0 {
        let cap_kbps = ((m.estimated_bps / 1000) * 80 / 100) as u32;
        if cap_kbps >= 400 {
            kbps = kbps.min(cap_kbps);
        }
    }

    EncodingTarget {
        target_fps: fps.max(15),
        target_bitrate_kbps: kbps.max(400),
        scale_percent: scale,
    }
}

/// Parse a `MAJOR.MINOR.PATCH` string (ignoring optional leading `v`).
pub fn parse_semver(v: &str) -> Option<(u32, u32, u32)> {
    let s = v.trim().strip_prefix('v').unwrap_or(v.trim());
    let mut it = s.split('.');
    let maj = it.next()?.parse().ok()?;
    let min = it.next().unwrap_or("0").parse().ok()?;
    let pat = it
        .next()
        .unwrap_or("0")
        .split('-')
        .next()?
        .parse()
        .ok()?;
    Some((maj, min, pat))
}

/// Returns `true` if `current < target` using SemVer ordering.
pub fn is_version_older(current: &str, target: &str) -> bool {
    match (parse_semver(current), parse_semver(target)) {
        (Some(c), Some(t)) => c < t,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_quotas_and_semver() {
        let admin = QuotaSnapshot { is_active: true, used: 5, limit: 5 };
        let reseller = QuotaSnapshot { is_active: true, used: 5, limit: 10 };
        assert_eq!(check_live_quota(&admin, &reseller), Err(QuotaError::AdminLiveLimit));
        assert!(is_version_older("0.1.0", "0.2.0"));
        assert!(is_version_older("0.1.9", "1.0.0"));
        assert!(!is_version_older("1.2.0", "1.2.0"));
        assert!(!is_version_older("2.0.0", "1.9.9"));
    }
}
