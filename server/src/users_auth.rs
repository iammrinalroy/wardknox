//! Dashboard User Management, PBKDF2-HMAC-SHA256 Password Hashing & TOTP (RFC 6238) 2FA.
//!
//! Security Properties:
//! - Passwords hashed with `ring::pbkdf2` (PBKDF2-HMAC-SHA256, 100,000 iterations, random 16-byte salt).
//! - Constant-time verification for both passwords and 6-digit TOTP codes.
//! - TOTP secrets encrypted at rest via `config_store` AES-256-GCM when `WARDKNOX_MASTER_KEY` is set.
//! - First-run setup (`/api/v1/auth/setup`) is permanently locked (409) once any user exists.
//! - Safety rail: cannot delete, disable, or demote the last active `admin` user.

use crate::config_store;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::Sha1;
use sqlx::{PgPool, Row};
use std::num::NonZeroU32;
use std::time::{SystemTime, UNIX_EPOCH};

const PBKDF2_ITERS: u32 = 600_000;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
pub const VALID_ROLES: &[&str] = &["admin", "analyst", "viewer"];

// ---------------------------------------------------------------------------
// Schema Migration
// ---------------------------------------------------------------------------

pub async fn ensure_users_schema(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS users (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            email TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'analyst', 'viewer')),
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            totp_enabled BOOLEAN NOT NULL DEFAULT false,
            is_active BOOLEAN NOT NULL DEFAULT true,
            last_login_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );",
    )
    .execute(pool)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Password Hashing (PBKDF2-HMAC-SHA256)
// ---------------------------------------------------------------------------

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    if password.len() < 8 {
        anyhow::bail!("Password must be at least 8 characters long.");
    }
    let mut salt = [0u8; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("random salt generation failed"))?;
    let mut out = [0u8; 32];
    let iters = NonZeroU32::new(PBKDF2_ITERS).unwrap();
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        password.as_bytes(),
        &mut out,
    );
    Ok(format!("pbkdf2${PBKDF2_ITERS}${}${}", B64.encode(salt), B64.encode(out)))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2" {
        return false;
    }
    let Ok(iters_num) = parts[1].parse::<u32>() else {
        return false;
    };
    let Some(iters) = NonZeroU32::new(iters_num) else {
        return false;
    };
    let (Ok(salt), Ok(expected)) = (B64.decode(parts[2]), B64.decode(parts[3])) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        password.as_bytes(),
        &expected,
    )
    .is_ok()
}

// ---------------------------------------------------------------------------
// Base32 & TOTP RFC 6238 (6 digits, 30s period, HMAC-SHA1)
// ---------------------------------------------------------------------------

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits_left: i32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | (byte as u32);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

fn base32_decode(encoded: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left: i32 = 0;
    for ch in encoded.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            b'=' | b' ' | b'-' => continue,
            _ => return None,
        };
        buffer = (buffer << 5) | (val as u32);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    Some(out)
}

pub fn generate_totp_secret() -> String {
    let mut raw = [0u8; 20];
    let _ = SystemRandom::new().fill(&mut raw);
    base32_encode(&raw)
}

pub fn build_otpauth_uri(email: &str, secret_b32: &str) -> String {
    let label = url_encode(&format!("Wardknox:{email}"));
    format!(
        "otpauth://totp/{label}?secret={secret_b32}&issuer=Wardknox&algorithm=SHA1&digits=6&period=30"
    )
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn totp_at_step(secret_bytes: &[u8], counter: u64) -> Option<String> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret_bytes).ok()?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let code = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    Some(format!("{:06}", code % 1_000_000))
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_totp_code(secret_b32: &str, code: &str) -> bool {
    let clean = code.trim().replace(' ', "");
    if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(secret_bytes) = base32_decode(secret_b32) else {
        return false;
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let step = now_secs / 30;
    for delta in [-1i64, 0, 1] {
        let candidate_step = (step as i64 + delta).max(0) as u64;
        if let Some(expected) = totp_at_step(&secret_bytes, candidate_step) {
            if ct_str_eq(&expected, &clean) {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Data Structures & Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct PublicUser {
    pub id: String,
    pub email: String,
    pub full_name: String,
    pub role: String,
    pub totp_enabled: bool,
    pub is_active: bool,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct SetupBody {
    pub full_name: String,
    pub email: String,
    pub password: String,
    pub totp_secret: Option<String>,
    pub totp_code: Option<String>,
    #[serde(default)]
    pub enable_2fa: bool,
}

#[derive(Debug, Deserialize)]
pub struct LoginBody {
    pub email: String,
    pub password: String,
    pub totp_code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateUserBody {
    pub full_name: String,
    pub email: String,
    pub role: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserBody {
    pub full_name: Option<String>,
    pub email: Option<String>,
    pub role: Option<String>,
    pub is_active: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordBody {
    pub current_password: Option<String>,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct EnableTotpBody {
    pub secret: Option<String>,
    pub code: String,
}

pub fn normalize_email(raw: &str) -> anyhow::Result<String> {
    let e = raw.trim().to_ascii_lowercase();
    if !e.contains('@') || !e.contains('.') || e.len() < 5 || e.len() > 254 {
        anyhow::bail!("Please enter a valid email address.");
    }
    Ok(e)
}

pub async fn count_users(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*)::bigint FROM users")
        .fetch_one(pool)
        .await
        .unwrap_or(0)
}

pub async fn count_active_admins(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*)::bigint FROM users WHERE role = 'admin' AND is_active = true",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0)
}

pub async fn list_users_public(pool: &PgPool) -> Vec<PublicUser> {
    sqlx::query(
        "SELECT id::text, email, full_name, role, totp_enabled, is_active, last_login_at, created_at
         FROM users ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| PublicUser {
        id: r.get(0),
        email: r.get(1),
        full_name: r.get(2),
        role: r.get(3),
        totp_enabled: r.get(4),
        is_active: r.get(5),
        last_login_at: r.get(6),
        created_at: r.get(7),
    })
    .collect()
}

pub async fn create_user_record(
    pool: &PgPool,
    full_name: &str,
    email: &str,
    role: &str,
    password: &str,
    totp_secret: Option<&str>,
    totp_enabled: bool,
) -> anyhow::Result<PublicUser> {
    let clean_name = full_name.trim();
    if clean_name.is_empty() {
        anyhow::bail!("Full name is required.");
    }
    let clean_email = normalize_email(email)?;
    let clean_role = role.trim().to_ascii_lowercase();
    if !VALID_ROLES.contains(&clean_role.as_str()) {
        anyhow::bail!("Invalid role '{clean_role}'. Use admin, analyst, or viewer.");
    }
    let pw_hash = hash_password(password)?;
    let enc_secret = totp_secret.map(config_store::encrypt_secret_if_configured);

    let r = sqlx::query(
        "INSERT INTO users (email, full_name, role, password_hash, totp_secret, totp_enabled)
         VALUES ($1,$2,$3,$4,$5,$6)
         RETURNING id::text, email, full_name, role, totp_enabled, is_active, last_login_at, created_at",
    )
    .bind(&clean_email)
    .bind(clean_name)
    .bind(&clean_role)
    .bind(&pw_hash)
    .bind(enc_secret)
    .bind(totp_enabled)
    .fetch_one(pool)
    .await?;

    Ok(PublicUser {
        id: r.get(0),
        email: r.get(1),
        full_name: r.get(2),
        role: r.get(3),
        totp_enabled: r.get(4),
        is_active: r.get(5),
        last_login_at: r.get(6),
        created_at: r.get(7),
    })
}

pub async fn authenticate_user(
    pool: &PgPool,
    email: &str,
    password: &str,
    totp_code: Option<&str>,
) -> Value {
    let Ok(clean_email) = normalize_email(email) else {
        return json!({ "ok": false, "error": "Invalid email or password." });
    };
    let row = sqlx::query(
        "SELECT id::text, email, full_name, role, password_hash, totp_secret, totp_enabled, is_active, last_login_at, created_at
         FROM users WHERE lower(email) = lower($1)",
    )
    .bind(&clean_email)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let Some(r) = row else {
        return json!({ "ok": false, "error": "Invalid email or password." });
    };
    let is_active: bool = r.get(7);
    let pw_hash: String = r.get(4);
    if !is_active || !verify_password(password, &pw_hash) {
        return json!({ "ok": false, "error": "Invalid email or password." });
    }

    let totp_enabled: bool = r.get(6);
    if totp_enabled {
        let Some(code) = totp_code.map(str::trim).filter(|s| !s.is_empty()) else {
            return json!({
                "ok": false,
                "requires_2fa": true,
                "error": "Enter your 6-digit authenticator code."
            });
        };
        let stored_secret: String = r.get::<Option<String>, _>(5).unwrap_or_default();
        let secret = config_store::decrypt_secret_if_encrypted(&stored_secret);
        if secret.is_empty() || !verify_totp_code(&secret, code) {
            return json!({
                "ok": false,
                "requires_2fa": true,
                "error": "Invalid 2FA authenticator code."
            });
        }
    }

    let uid: String = r.get(0);
    let _ = sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1::uuid")
        .bind(&uid)
        .execute(pool)
        .await;

    let user = PublicUser {
        id: uid,
        email: r.get(1),
        full_name: r.get(2),
        role: r.get(3),
        totp_enabled,
        is_active,
        last_login_at: Some(Utc::now()),
        created_at: r.get(9),
    };
    json!({ "ok": true, "user": user })
}

pub fn store_totp_secret_encrypted(secret_b32: &str) -> String {
    config_store::encrypt_secret_if_configured(secret_b32)
}

pub fn load_totp_secret_decrypted(stored: &str) -> String {
    config_store::decrypt_secret_if_encrypted(stored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_verify() {
        let h = hash_password("Sup3rStrongPass!").unwrap();
        assert!(verify_password("Sup3rStrongPass!", &h));
        assert!(!verify_password("WrongPass!", &h));
    }

    #[test]
    fn totp_roundtrip_current_step() {
        let secret = generate_totp_secret();
        let raw = base32_decode(&secret).unwrap();
        let step = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 30;
        let code = totp_at_step(&raw, step).unwrap();
        assert!(verify_totp_code(&secret, &code));
        assert!(!verify_totp_code(&secret, "000000") || code == "000000");
    }
}
