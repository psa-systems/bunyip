//! TOTP two-factor authentication service

use argon2::password_hash::phc::PasswordHash;
use argon2::{
    password_hash::{PasswordHasher, PasswordVerifier},
    Argon2, Params,
};
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use crate::errors::AppError;
use crate::repositories::TotpRepository;
use crate::services::auth::generate_secure_token;
use crate::services::{argon2_offload, EncryptionKeySet};

// SPEC-8.37.1
/// RFC 6238 time step, in seconds. Also the size of the backward tolerance
/// `match_step` applies.
const TOTP_STEP_SECS: u64 = 30;

// SPEC-8.36.2
/// How long a setup token stays usable.
const SETUP_TOKEN_TTL_MINUTES: i64 = 15;

// SPEC-8.36.3
/// Refusal for starting setup on an account that already has two-factor.
pub const ALREADY_ENROLLED_MESSAGE: &str =
    "Two-factor is already on. Use Reset authenticator app to change it.";

// SPEC-8.36.5
/// Refusal for a missing, wrong or expired setup token.
pub const SETUP_EXPIRED_MESSAGE: &str = "This setup expired. Start again.";

/// The validation error every setup-token refusal returns.
/// SPEC-8.36.1: strip characters that would break the `otpauth://` LABEL
/// parse from an issuer value. `totp_rs::TOTP::new` refuses an issuer whose
/// text clashes with the `issuer:account` separator, so a brand name
/// configured with a literal colon (`"My Brand: Staff"`) would fail enrolment
/// and sign-in alike. Replacing the colon with a hyphen preserves readability
/// in the authenticator app. An all-whitespace result after stripping would
/// also be refused by `TOTP::new`; fall back to a safe default in that case
/// so a mis-configured brand never fully blocks two-factor.
pub(crate) fn sanitize_issuer(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c == ':' { '-' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Account".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn setup_token_error() -> AppError {
    AppError::validation("setup_token", SETUP_EXPIRED_MESSAGE)
}

/// Response from beginning 2FA setup
pub struct TotpSetupInfo {
    pub otpauth_uri: String,
    pub secret: String,
}

/// A started setup: the key to show plus the one-time token that confirm and
/// resume require.
pub struct TotpSetupStart {
    pub otpauth_uri: String,
    pub secret: String,
    pub setup_token: String,
}

/// TOTP service for managing two-factor authentication
pub struct TotpService {
    key_set: EncryptionKeySet,
    issuer: String,
    pool: PgPool,
    /// The admin-managed branding record. The issuer label a new
    /// enrolment is stamped with follows the product name here rather than the
    /// `APP_NAME` fixed at construction. `None` before `main` attaches it, and
    /// in the bootstrap binary, where the constructor argument stands.
    branding: std::sync::RwLock<Option<std::sync::Arc<crate::models::BrandingCache>>>,
}

impl TotpService {
    pub fn new(key_set: EncryptionKeySet, issuer: String, pool: PgPool) -> Self {
        Self {
            key_set,
            issuer,
            pool,
            branding: std::sync::RwLock::new(None),
        }
    }

    /// Attach the process-wide branding cache. Called once from
    /// `main` before the listener binds; safe to call again (it replaces).
    pub fn set_branding_cache(&self, cache: std::sync::Arc<crate::models::BrandingCache>) {
        *self.branding.write().unwrap_or_else(|e| e.into_inner()) = Some(cache);
    }

    // SPEC-8.36.1
    /// The issuer label stamped into a new enrolment's `otpauth://` URI.
    ///
    /// Existing enrolments keep whatever label they were created with: the
    /// issuer is part of the QR payload only, never of the code computation, so
    /// a rename neither invalidates nor migrates `user_totp` rows.
    ///
    /// A colon in the brand name would break the `otpauth://` LABEL parse
    /// (`issuer:account` uses it as a literal separator) and `totp_rs::TOTP::new`
    /// refuses the construction, so the one place the issuer is read strips
    /// colons here. Every call site already goes through this function.
    fn issuer(&self) -> String {
        let raw = match self
            .branding
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            Some(cache) => cache.brand_name(),
            None => self.issuer.clone(),
        };
        sanitize_issuer(&raw)
    }

    /// Returns a reference to the encryption key set (used by admin rotation endpoints).
    pub fn key_set(&self) -> &EncryptionKeySet {
        &self.key_set
    }

    // SPEC-8.36.2, SPEC-8.36.3
    /// Begin 2FA setup: a new secret plus a one-time setup token. The caller
    /// checks the password first; an enrolled account gets 409.
    pub async fn begin_setup(
        &self,
        user_id: Uuid,
        email: &str,
    ) -> Result<TotpSetupStart, AppError> {
        let secret = Secret::generate_secret();
        let secret_bytes = secret
            .to_bytes()
            .map_err(|e| AppError::internal(format!("Failed to generate TOTP secret: {}", e)))?;

        let totp = self.build_totp(&secret_bytes, email)?;
        let otpauth_uri = totp.get_url();
        let secret_base32 = data_encoding::BASE32_NOPAD.encode(&secret_bytes);

        let (encrypted, nonce, key_version) = self.key_set.encrypt(&secret_bytes)?;
        let setup_token = generate_secure_token(32);
        let expires_at = Utc::now() + Duration::minutes(SETUP_TOKEN_TTL_MINUTES);
        let stored = TotpRepository::upsert_totp(
            &self.pool,
            user_id,
            &encrypted,
            &nonce,
            key_version,
            &Self::hash_setup_token(&setup_token),
            expires_at,
        )
        .await?;
        if stored.is_none() {
            return Err(AppError::conflict(ALREADY_ENROLLED_MESSAGE));
        }

        Ok(TotpSetupStart {
            otpauth_uri,
            secret: secret_base32,
            setup_token,
        })
    }

    // SPEC-8.36.5
    /// Re-show an unfinished setup's key for its live setup token, without
    /// minting a new secret.
    pub async fn resume_setup(
        &self,
        user_id: Uuid,
        email: &str,
        setup_token: &str,
    ) -> Result<TotpSetupInfo, AppError> {
        let record = TotpRepository::find_by_user_id(&self.pool, user_id)
            .await?
            .ok_or_else(setup_token_error)?;
        if record.verified {
            return Err(AppError::conflict(ALREADY_ENROLLED_MESSAGE));
        }
        if !Self::setup_token_live(
            record.setup_token_hash.as_deref(),
            record.setup_token_expires_at,
            &Self::hash_setup_token(setup_token),
            Utc::now(),
        ) {
            return Err(setup_token_error());
        }

        let secret =
            self.key_set
                .decrypt(&record.encrypted_secret, &record.nonce, record.key_version)?;
        Ok(TotpSetupInfo {
            otpauth_uri: self.build_totp(&secret, email)?.get_url(),
            secret: data_encoding::BASE32_NOPAD.encode(&secret),
        })
    }

    // SPEC-8.36.6
    /// Confirm 2FA setup with its setup token and a TOTP code, then generate
    /// recovery codes. A bad token enrolls nothing.
    pub async fn confirm_setup(
        &self,
        user_id: Uuid,
        setup_token: &str,
        code: &str,
    ) -> Result<Vec<String>, AppError> {
        let totp_record = TotpRepository::find_by_user_id(&self.pool, user_id)
            .await?
            .ok_or_else(setup_token_error)?;

        if totp_record.verified {
            return Err(AppError::conflict("2FA is already enabled"));
        }

        let token_hash = Self::hash_setup_token(setup_token);
        if !Self::setup_token_live(
            totp_record.setup_token_hash.as_deref(),
            totp_record.setup_token_expires_at,
            &token_hash,
            Utc::now(),
        ) {
            return Err(setup_token_error());
        }

        // Decrypt secret and verify code
        let secret = self.key_set.decrypt(
            &totp_record.encrypted_secret,
            &totp_record.nonce,
            totp_record.key_version,
        )?;
        if !self.check_and_claim_code(user_id, &secret, code).await? {
            return Err(AppError::validation("code", "Invalid verification code"));
        }

        // SPEC-8.36.7
        // The guarded update burns the token, so a racing confirm cannot enroll twice.
        if !TotpRepository::complete_setup(&self.pool, user_id, &token_hash).await? {
            return Err(setup_token_error());
        }

        let codes = self.generate_and_store_recovery_codes(user_id).await?;
        Ok(codes)
    }

    // SPEC-8.36.8, SPEC-8.36.9
    /// Enroll a PRESET base32 TOTP secret and mark it verified immediately,
    /// skipping the interactive `begin_setup` -> `confirm_setup` (live-code)
    /// flow. For trusted NON-INTERACTIVE provisioning only (the E2E bootstrap,
    /// (the e2e-bootstrap re-seed path): a re-seeded test account keeps a STABLE, known TOTP secret,
    /// so the shared E2E TOTP secret need not be rotated on every re-seed. Uses
    /// the SAME AES-256-GCM key set as `begin_setup` + `confirm_setup`, so the
    /// stored secret verifies through the normal login path. Unlike setup it
    /// replaces a verified row (`replace_totp`), which is what keeps a re-seed
    /// idempotent. NEVER call this from a request handler: it enables 2FA with
    /// no possession proof.
    pub async fn enroll_preset(&self, user_id: Uuid, base32_secret: &str) -> Result<(), AppError> {
        // Normalize to the encoding `begin_setup` emits (upper-case, unpadded).
        let normalized: String = base32_secret
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '=')
            .collect::<String>()
            .to_uppercase();
        let secret_bytes = data_encoding::BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|_| {
                AppError::validation("totp_secret", "preset TOTP secret is not valid base32")
            })?;
        // Reject a secret too short/malformed to build a usable TOTP before we
        // persist it (`build_totp` applies totp_rs's length checks).
        self.build_totp(&secret_bytes, "e2e")?;

        let (encrypted, nonce, key_version) = self.key_set.encrypt(&secret_bytes)?;
        TotpRepository::replace_totp(&self.pool, user_id, &encrypted, &nonce, key_version).await?;
        TotpRepository::mark_verified(&self.pool, user_id).await?;
        Ok(())
    }

    // SPEC-8.37.3
    /// Verify a TOTP code for login
    pub async fn verify_code(&self, user_id: Uuid, code: &str) -> Result<bool, AppError> {
        let totp_record = TotpRepository::find_by_user_id(&self.pool, user_id)
            .await?
            .ok_or(AppError::not_found("TOTP configuration"))?;

        if !totp_record.verified {
            return Ok(false);
        }

        let secret = self.key_set.decrypt(
            &totp_record.encrypted_secret,
            &totp_record.nonce,
            totp_record.key_version,
        )?;
        self.check_and_claim_code(user_id, &secret, code).await
    }

    // SPEC-8.38.4, SPEC-8.38.6
    /// Verify a recovery code (marks it as used if valid).
    /// Supports both legacy unsalted SHA-256 hashes and new Argon2id hashes.
    pub async fn verify_recovery_code(&self, user_id: Uuid, code: &str) -> Result<bool, AppError> {
        let normalized = code.to_uppercase().replace('-', "");

        let unused_codes =
            TotpRepository::find_all_unused_recovery_codes(&self.pool, user_id).await?;

        // Up to 8 Argon2 verifies, all in ONE blocking task rather than one task
        // per code, so the whole loop leaves the request future free.
        let matched = argon2_offload::offload("recovery code verify", move || {
            for recovery_code in unused_codes {
                if Self::verify_code_against_hash(&normalized, &recovery_code.code_hash)? {
                    return Ok(Some(recovery_code.id));
                }
            }
            Ok(None)
        })
        .await?;

        let Some(code_id) = matched else {
            return Ok(false);
        };

        // The read above only found the code unused; a concurrent
        // redemption may have claimed it in the meantime. The guarded update's
        // `rows_affected` is the actual race arbiter, so treat a lost race as
        // redemption failure rather than a successful login.
        TotpRepository::mark_recovery_code_used(&self.pool, code_id).await
    }

    // SPEC-8.38.3
    /// Regenerate recovery codes (requires 2FA to be enabled)
    pub async fn regenerate_recovery_codes(&self, user_id: Uuid) -> Result<Vec<String>, AppError> {
        let totp_record = TotpRepository::find_by_user_id(&self.pool, user_id)
            .await?
            .ok_or(AppError::not_found("TOTP configuration"))?;

        if !totp_record.verified {
            return Err(AppError::validation("2fa", "2FA is not enabled"));
        }

        self.generate_and_store_recovery_codes(user_id).await
    }

    // SPEC-8.37.4
    /// Begin an authenticator re-key. Generates a fresh secret and
    /// stages it in the pending columns WITHOUT disabling the active secret, so
    /// the old authenticator keeps working until `confirm_rekey`. The caller
    /// (handler) enforces the step-up gate (password + a live code).
    pub async fn begin_rekey(&self, user_id: Uuid, email: &str) -> Result<TotpSetupInfo, AppError> {
        let existing = TotpRepository::find_by_user_id(&self.pool, user_id)
            .await?
            .ok_or(AppError::not_found("TOTP configuration"))?;
        if !existing.verified {
            return Err(AppError::validation("2fa", "2FA is not enabled"));
        }

        let secret = Secret::generate_secret();
        let secret_bytes = secret
            .to_bytes()
            .map_err(|e| AppError::internal(format!("Failed to generate TOTP secret: {}", e)))?;
        let totp = self.build_totp(&secret_bytes, email)?;
        let otpauth_uri = totp.get_url();
        let secret_base32 = data_encoding::BASE32_NOPAD.encode(&secret_bytes);

        let (encrypted, nonce, key_version) = self.key_set.encrypt(&secret_bytes)?;
        TotpRepository::stage_pending_secret(&self.pool, user_id, &encrypted, &nonce, key_version)
            .await?;

        Ok(TotpSetupInfo {
            otpauth_uri,
            secret: secret_base32,
        })
    }

    // SPEC-8.37.5, SPEC-8.37.6
    /// Confirm an authenticator re-key by verifying a code against
    /// the staged pending secret, then promote it to active and regenerate
    /// recovery codes. Fails (leaving the active secret untouched) if no re-key
    /// is in progress or the code is wrong.
    pub async fn confirm_rekey(&self, user_id: Uuid, code: &str) -> Result<Vec<String>, AppError> {
        let record = TotpRepository::find_by_user_id(&self.pool, user_id)
            .await?
            .ok_or(AppError::not_found("TOTP configuration"))?;

        let (penc, pnonce, pkv) = match (
            record.pending_encrypted_secret.as_ref(),
            record.pending_nonce.as_ref(),
            record.pending_key_version,
        ) {
            (Some(e), Some(n), Some(k)) => (e, n, k),
            _ => {
                return Err(AppError::validation(
                    "2fa",
                    "No authenticator reset is in progress",
                ))
            }
        };

        let secret = self.key_set.decrypt(penc, pnonce, pkv)?;
        // The claimed step counter is per user, not per secret, so it carries
        // over the promotion below: a code from the NEW authenticator landing in
        // a step the OLD one already consumed costs one 30s wait, which is the
        // safe direction to err (per the backward-tolerance rule).
        if !self.check_and_claim_code(user_id, &secret, code).await? {
            return Err(AppError::validation("code", "Invalid verification code"));
        }

        // Promote pending -> active; the guarded UPDATE only touches a row that
        // still has a complete pending secret, so a concurrent confirm cannot
        // double-promote or null out the active secret.
        if TotpRepository::promote_pending_secret(&self.pool, user_id).await? == 0 {
            return Err(AppError::validation(
                "2fa",
                "No authenticator reset is in progress",
            ));
        }

        let codes = self.generate_and_store_recovery_codes(user_id).await?;
        Ok(codes)
    }

    // SPEC-8.36.10
    /// Disable 2FA for a user
    pub async fn disable(&self, user_id: Uuid) -> Result<(), AppError> {
        TotpRepository::delete_by_user_id(&self.pool, user_id).await?;
        Ok(())
    }

    // SPEC-8.36.10
    /// Check if 2FA is enabled for a user
    pub async fn is_enabled(&self, user_id: Uuid) -> Result<bool, AppError> {
        match TotpRepository::find_by_user_id(&self.pool, user_id).await? {
            Some(record) => Ok(record.verified),
            None => Ok(false),
        }
    }

    // SPEC-8.36.10
    /// Get the count of remaining unused recovery codes
    pub async fn recovery_codes_remaining(&self, user_id: Uuid) -> Result<i64, AppError> {
        let count = TotpRepository::count_unused_recovery_codes(&self.pool, user_id).await?;
        Ok(count)
    }

    // --- Internal helpers ---

    /// SHA-256 (hex) of a setup token; only this is stored.
    fn hash_setup_token(token: &str) -> String {
        format!("{:x}", Sha256::digest(token.as_bytes()))
    }

    // SPEC-8.36.4
    /// Whether a stored setup token hash matches `token_hash` and has not
    /// expired at `now`. Constant-time on the hash comparison.
    fn setup_token_live(
        stored_hash: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> bool {
        match (stored_hash, expires_at) {
            (Some(stored), Some(expires_at)) => {
                let matches: bool = stored.as_bytes().ct_eq(token_hash.as_bytes()).into();
                matches && expires_at > now
            }
            _ => false,
        }
    }

    // SPEC-8.36.1
    fn build_totp(&self, secret: &[u8], account_name: &str) -> Result<TOTP, AppError> {
        // skew = 0: totp_rs's skew is SYMMETRIC (each unit adds the step before
        // AND after, so skew=1 accepts 3 codes at once and lets a client with a
        // fast clock authenticate early), which multiplies an attacker's
        // per-guess success probability. The acceptance window is widened
        // backward only, outside this constructor: see `match_step`.
        TOTP::new(
            Algorithm::SHA1,
            6,
            0,
            TOTP_STEP_SECS,
            secret.to_vec(),
            Some(self.issuer()),
            account_name.to_string(),
        )
        .map_err(|e| AppError::internal(format!("Failed to create TOTP: {}", e)))
    }

    /// Verify `code` against the current step and the immediately preceding
    /// one, returning the matched step number so the caller can consume it.
    fn check_code(&self, secret: &[u8], code: &str) -> Result<Option<i64>, AppError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| AppError::internal(format!("System time error: {}", e)))?
            .as_secs();
        Self::match_step(secret, &self.issuer(), code, now)
    }

    // SPEC-8.37.1
    /// Match `code` at unix time `now` against the current step and the one
    /// before it, backward only, and return the step it belongs to.
    ///
    /// The initial enforcement path accepted only the current step to keep the brute-force
    /// surface at one live code. That window is not "30 seconds" but "whatever
    /// is left of the current step", which averages 15s and is routinely under
    /// 2s, so a code read late in a step and typed correctly was rejected
    /// (step-boundary HAR). RFC 6238 section 5.1 sanctions at most one step backward
    /// to absorb typing and transmission delay, so the TOTP stays at skew = 0
    /// (whose symmetric widening would also accept a FUTURE code) and the
    /// previous step is probed explicitly at `now - 30`. Two live codes instead
    /// of one takes the per-guess probability from 1e-6 to 2e-6, still
    /// negligible against the 5-failures-per-900s per-account cap
    /// (`RateLimitConfig::TWO_FACTOR_VERIFY_FAILURES`). What makes the wider
    /// window safe is single use: every caller claims the returned step via
    /// `TotpRepository::claim_totp_step`, so an accepted code is never accepted
    /// twice (RFC 6238 section 5.2), where previously an observed code stayed
    /// replayable for the rest of its step.
    fn match_step(
        secret: &[u8],
        issuer: &str,
        code: &str,
        now: u64,
    ) -> Result<Option<i64>, AppError> {
        // Allow spaced format (e.g. "123 456" -> "123456")
        let code = code.replace(' ', "");
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            0,
            TOTP_STEP_SECS,
            secret.to_vec(),
            Some(issuer.to_string()),
            String::new(),
        )
        .map_err(|e| {
            AppError::internal(format!("Failed to create TOTP for verification: {}", e))
        })?;

        for back in [0, TOTP_STEP_SECS] {
            let ts = now.saturating_sub(back);
            if totp.check(&code, ts) {
                return Ok(Some((ts / TOTP_STEP_SECS) as i64));
            }
        }
        Ok(None)
    }

    // SPEC-8.37.2
    /// Verify `code` and consume its step in one shot. `false`
    /// means either no step matched or the matched step was already consumed;
    /// the two are deliberately indistinguishable to the caller so a replay
    /// looks exactly like a wrong code.
    async fn check_and_claim_code(
        &self,
        user_id: Uuid,
        secret: &[u8],
        code: &str,
    ) -> Result<bool, AppError> {
        let Some(step) = self.check_code(secret, code)? else {
            return Ok(false);
        };
        Ok(TotpRepository::claim_totp_step(&self.pool, user_id, step).await? > 0)
    }

    // SPEC-8.38.2
    async fn generate_and_store_recovery_codes(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<String>, AppError> {
        // All 8 Argon2 hashes in ONE blocking task, not one task per code
        // (one offload per batch, not per code).
        let (codes, hashes) = argon2_offload::offload("recovery code hash", || {
            let mut codes = Vec::with_capacity(8);
            let mut hashes = Vec::with_capacity(8);

            for _ in 0..8 {
                let code = Self::generate_recovery_code();
                let normalized = code.replace('-', "");
                let hash = Self::hash_code_argon2(&normalized)?;
                codes.push(code);
                hashes.push(hash);
            }

            Ok((codes, hashes))
        })
        .await?;

        TotpRepository::insert_recovery_codes(&self.pool, user_id, &hashes).await?;

        Ok(codes)
    }

    // SPEC-8.38.1
    /// Generate a single recovery code.
    ///
    /// 10 random bytes (80 bits of entropy) from the CSPRNG, base32-encoded into
    /// 16 characters and grouped into four hyphen-separated blocks for
    /// readability. The previous format drew only 4 bytes / 32 bits
    /// and rendered 8 hex chars, which - with 8 live codes per account and a
    /// rate limit that an attacker can sidestep by rotating source IPs - was
    /// brute-forceable against the 2FA challenge endpoint. 80 bits clears the
    /// OWASP >=64-bit bar for backup codes. The hyphens are display-only: both
    /// this generator and `verify_recovery_code` normalise by stripping hyphens
    /// and upper-casing before hashing, so a user may enter the code with or
    /// without the grouping.
    fn generate_recovery_code() -> String {
        let mut bytes = [0u8; 10];
        rand::thread_rng().fill_bytes(&mut bytes);
        // 10 bytes -> exactly 16 base32 chars (no padding); already uppercase.
        let encoded = data_encoding::BASE32_NOPAD.encode(&bytes);
        format!(
            "{}-{}-{}-{}",
            &encoded[0..4],
            &encoded[4..8],
            &encoded[8..12],
            &encoded[12..16],
        )
    }

    /// Legacy unsalted SHA-256 hash (kept for verifying existing codes)
    fn hash_code(code: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(code.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    /// Salted Argon2id hash for new recovery codes. `hash_password` draws
    /// the salt from the `getrandom`-feature RNG, which argon2 enables by
    /// default; the password-hash 0.6 API dropped the explicit
    /// `SaltString` parameter the 0.5 call site used.
    fn hash_code_argon2(code: &str) -> Result<String, AppError> {
        let params = Params::new(19 * 1024, 2, 1, None)
            .map_err(|e| AppError::internal(format!("Argon2 params error: {}", e)))?;
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

        let hash = argon2
            .hash_password(code.as_bytes())
            .map_err(|e| AppError::internal(format!("Recovery code hashing failed: {}", e)))?;

        Ok(hash.to_string())
    }

    // SPEC-8.38.4
    /// Detect legacy unsalted SHA-256 hashes (64 hex chars)
    fn is_legacy_hash(hash: &str) -> bool {
        hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
    }

    // SPEC-8.38.5
    /// Verify a code against a stored hash, supporting both legacy SHA-256 and Argon2id
    fn verify_code_against_hash(code: &str, stored_hash: &str) -> Result<bool, AppError> {
        if Self::is_legacy_hash(stored_hash) {
            // Legacy path previously compared with `==`, which
            // byte-compares in short-circuit order. Use constant-time
            // comparison like the setup-token path above (`stored.ct_eq(...)`)
            // to match the existing convention and avoid a timing side channel
            // on the legacy hash prefix.
            let computed = Self::hash_code(code);
            let matches: bool = computed.as_bytes().ct_eq(stored_hash.as_bytes()).into();
            Ok(matches)
        } else {
            let parsed = PasswordHash::new(stored_hash)
                .map_err(|e| AppError::internal(format!("Invalid hash format: {}", e)))?;
            let params = Params::new(19 * 1024, 2, 1, None)
                .map_err(|e| AppError::internal(format!("Argon2 params error: {}", e)))?;
            let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
            Ok(argon2.verify_password(code.as_bytes(), &parsed).is_ok())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::EncryptionKeySet;

    #[test]
    fn sanitize_issuer_replaces_colons() {
        assert_eq!(sanitize_issuer("My Brand: Staff"), "My Brand- Staff");
        assert_eq!(sanitize_issuer("a:b:c"), "a-b-c");
    }

    #[test]
    fn sanitize_issuer_keeps_ordinary_names() {
        assert_eq!(sanitize_issuer("MyBrand"), "MyBrand");
        assert_eq!(sanitize_issuer("Example Corp"), "Example Corp");
    }

    #[test]
    fn sanitize_issuer_trims_and_defaults() {
        assert_eq!(sanitize_issuer("  Trimmed  "), "Trimmed");
        assert_eq!(sanitize_issuer(""), "Account");
        assert_eq!(sanitize_issuer("   "), "Account");
        assert_eq!(sanitize_issuer(":"), "Account");
    }

    /// SPEC-8.36.1: with a sanitised issuer `TOTP::new` constructs cleanly
    /// where a raw colon-carrying brand name previously failed, so enrolment
    /// and the sign-in `match_step` probe both get a working TOTP.
    #[test]
    fn totp_new_accepts_sanitised_issuer() {
        let issuer = sanitize_issuer("Example: Staff");
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            0,
            TOTP_STEP_SECS,
            b"12345678901234567890".to_vec(),
            Some(issuer),
            "alice@example.test".to_string(),
        );
        assert!(totp.is_ok(), "sanitised issuer must build a valid TOTP");
    }

    fn test_key_set() -> EncryptionKeySet {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(b"test-encrypt-key");
        key[16..].copy_from_slice(b"0123456789abcdef");
        EncryptionKeySet {
            current: key,
            current_version: 1,
            previous: Vec::new(),
        }
    }

    // -- Acceptance window + single use --

    const TEST_ISSUER: &str = "bunyip-test";
    /// RFC 6238 test key; 20 bytes clears totp_rs's 128-bit minimum.
    const TEST_SECRET: &[u8] = b"12345678901234567890";
    /// The failing submission from the HAR that drove this change: 0.321s after a step
    /// boundary (`1785500160 % 30 == 0`), holding the code of the step that had
    /// just ended.
    const NOW: u64 = 1_785_500_160;

    fn code_at(ts: u64) -> String {
        TOTP::new(
            Algorithm::SHA1,
            6,
            0,
            TOTP_STEP_SECS,
            TEST_SECRET.to_vec(),
            Some(TEST_ISSUER.to_string()),
            String::new(),
        )
        .unwrap()
        .generate(ts)
    }

    fn match_at(code: &str, now: u64) -> Option<i64> {
        TotpService::match_step(TEST_SECRET, TEST_ISSUER, code, now).unwrap()
    }

    /// The single-use guard as a predicate, mirroring the WHERE clause of
    /// `TotpRepository::claim_totp_step` (`last_used_step IS NULL OR
    /// last_used_step < $step`). The database applies it atomically; this lets
    /// the replay cases below run without one.
    fn claim(last_used_step: &mut Option<i64>, step: i64) -> bool {
        if last_used_step.is_none_or(|last| step > last) {
            *last_used_step = Some(step);
            true
        } else {
            false
        }
    }

    /// Verify + consume, the way `check_and_claim_code` does.
    fn verify_and_claim(code: &str, now: u64, last_used_step: &mut Option<i64>) -> bool {
        match match_at(code, now) {
            Some(step) => claim(last_used_step, step),
            None => false,
        }
    }

    #[test]
    fn current_step_code_is_accepted() {
        let step = (NOW / TOTP_STEP_SECS) as i64;
        assert_eq!(match_at(&code_at(NOW), NOW), Some(step));
    }

    #[test]
    fn previous_step_code_is_accepted() {
        // Read in the last second of a step, submitted just after the boundary.
        let code = code_at(NOW - 1);
        assert_eq!(
            match_at(&code, NOW),
            Some((NOW / TOTP_STEP_SECS) as i64 - 1)
        );
    }

    #[test]
    fn two_steps_ago_code_is_rejected() {
        assert_eq!(match_at(&code_at(NOW - 2 * TOTP_STEP_SECS), NOW), None);
    }

    #[test]
    fn future_step_code_is_rejected() {
        // Tolerance is backward only: a client with a fast clock cannot
        // authenticate early.
        assert_eq!(match_at(&code_at(NOW + TOTP_STEP_SECS), NOW), None);
    }

    #[test]
    fn replay_at_same_step_is_rejected() {
        let code = code_at(NOW);
        let mut last_used = None;
        assert!(verify_and_claim(&code, NOW, &mut last_used));
        assert!(!verify_and_claim(&code, NOW, &mut last_used));
    }

    #[test]
    fn replay_across_the_accepted_pair_is_rejected() {
        // Accepted as the CURRENT step, then re-submitted a step later when the
        // same code is still inside the backward tolerance.
        let code = code_at(NOW);
        let mut last_used = None;
        assert!(verify_and_claim(&code, NOW, &mut last_used));
        assert!(!verify_and_claim(
            &code,
            NOW + TOTP_STEP_SECS,
            &mut last_used
        ));
    }

    #[test]
    fn claiming_a_step_also_burns_older_steps() {
        // The counter is monotonic, so a previous-step code is refused once a
        // newer step has been consumed.
        let mut last_used = None;
        assert!(verify_and_claim(&code_at(NOW), NOW, &mut last_used));
        assert!(!verify_and_claim(
            &code_at(NOW - TOTP_STEP_SECS),
            NOW,
            &mut last_used
        ));
    }

    #[test]
    fn next_step_code_is_accepted_once_that_step_arrives() {
        // The window moves with the clock: a code rejected as future is
        // accepted 30s later, and only once.
        let code = code_at(NOW + TOTP_STEP_SECS);
        let mut last_used = None;
        assert!(!verify_and_claim(&code, NOW, &mut last_used));
        assert!(verify_and_claim(
            &code,
            NOW + TOTP_STEP_SECS,
            &mut last_used
        ));
        assert!(!verify_and_claim(
            &code,
            NOW + TOTP_STEP_SECS,
            &mut last_used
        ));
    }

    // -- encrypt/decrypt round-trip --

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let ks = test_key_set();
        let secret = b"my-totp-secret-data";

        let (encrypted, nonce, version) = ks.encrypt(secret).unwrap();
        assert_eq!(version, 1);

        let decrypted = ks.decrypt(&encrypted, &nonce, 1).unwrap();
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let ks = test_key_set();
        let (encrypted, nonce, _) = ks.encrypt(b"secret-data").unwrap();

        let wrong_ks = EncryptionKeySet {
            current: [0xFFu8; 32],
            current_version: 1,
            previous: Vec::new(),
        };
        assert!(wrong_ks.decrypt(&encrypted, &nonce, 1).is_err());
    }

    // -- generate_recovery_code --

    #[test]
    fn recovery_code_format() {
        let code = TotpService::generate_recovery_code();
        // Format: XXXX-XXXX-XXXX-XXXX => 16 base32 chars + 3 hyphens = 19.
        assert_eq!(code.len(), 19);
        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 4);
        for group in &groups {
            assert_eq!(group.len(), 4);
            // Base32 alphabet (RFC 4648): uppercase A-Z and digits 2-7.
            assert!(group
                .chars()
                .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)));
        }
    }

    #[test]
    fn recovery_code_has_at_least_64_bits_entropy() {
        // 16 base32 chars carry 80 bits; assert we are well above the
        // brute-forceable 32-bit width the previous format used.
        let code = TotpService::generate_recovery_code();
        let normalized = code.replace('-', "");
        let decoded = data_encoding::BASE32_NOPAD
            .decode(normalized.as_bytes())
            .expect("recovery code is valid base32");
        assert_eq!(decoded.len(), 10); // 10 bytes = 80 bits
    }

    #[test]
    fn generated_recovery_code_verifies_against_its_hash() {
        // End-to-end: a freshly generated code, normalised and hashed the way
        // storage does it, must verify when re-entered.
        let code = TotpService::generate_recovery_code();
        let normalized = code.replace('-', "");
        let hash = TotpService::hash_code_argon2(&normalized).unwrap();
        // verify path upper-cases and strips hyphens before comparing.
        let entered = code.to_uppercase().replace('-', "");
        assert!(TotpService::verify_code_against_hash(&entered, &hash).unwrap());
    }

    #[test]
    fn recovery_codes_are_unique() {
        let code1 = TotpService::generate_recovery_code();
        let code2 = TotpService::generate_recovery_code();
        // Extremely unlikely to collide
        assert_ne!(code1, code2);
    }

    // -- hash_code --

    #[test]
    fn hash_code_deterministic() {
        let hash1 = TotpService::hash_code("ABCD1234");
        let hash2 = TotpService::hash_code("ABCD1234");
        assert_eq!(hash1, hash2);
        // SHA256 = 64 hex chars
        assert_eq!(hash1.len(), 64);
    }

    #[test]
    fn hash_code_different_inputs() {
        let hash1 = TotpService::hash_code("CODE1");
        let hash2 = TotpService::hash_code("CODE2");
        assert_ne!(hash1, hash2);
    }

    // -- key rotation scenarios --

    fn rotated_key() -> [u8; 32] {
        [0xDD; 32]
    }

    #[test]
    fn decrypt_totp_secret_with_previous_key() {
        let ks_v1 = test_key_set();
        let totp_secret = b"JBSWY3DPEHPK3PXP"; // typical TOTP base32 secret

        // Encrypt with v1
        let (ct, nonce, _) = ks_v1.encrypt(totp_secret).unwrap();

        // Rotate: new key is current, old key is previous
        let ks_v2 = EncryptionKeySet {
            current: rotated_key(),
            current_version: 2,
            previous: vec![ks_v1.current],
        };

        // Should decrypt via fallback to previous key
        let decrypted = ks_v2.decrypt(&ct, &nonce, 1).unwrap();
        assert_eq!(decrypted, totp_secret);
    }

    #[test]
    fn reencrypt_totp_secret_roundtrip() {
        let ks_v1 = test_key_set();
        let totp_secret = b"JBSWY3DPEHPK3PXP";

        // Encrypt with v1
        let (ct_old, nonce_old, _) = ks_v1.encrypt(totp_secret).unwrap();

        // Rotate to v2
        let ks_v2 = EncryptionKeySet {
            current: rotated_key(),
            current_version: 2,
            previous: vec![ks_v1.current],
        };

        // Simulate re-encryption: decrypt old, encrypt new
        let plain = ks_v2.decrypt(&ct_old, &nonce_old, 1).unwrap();
        let (ct_new, nonce_new, ver_new) = ks_v2.encrypt(&plain).unwrap();
        assert_eq!(ver_new, 2);

        // After removing old key, new ciphertext still decrypts
        let ks_v2_only = EncryptionKeySet {
            current: rotated_key(),
            current_version: 2,
            previous: Vec::new(),
        };
        let final_plain = ks_v2_only.decrypt(&ct_new, &nonce_new, 2).unwrap();
        assert_eq!(final_plain, totp_secret);
    }

    #[test]
    fn new_totp_setup_uses_current_version() {
        // After rotation, new encryptions should use the current version
        let ks_v2 = EncryptionKeySet {
            current: rotated_key(),
            current_version: 2,
            previous: vec![test_key_set().current],
        };

        let (_, _, version) = ks_v2.encrypt(b"new-totp-secret").unwrap();
        assert_eq!(version, 2);
    }

    #[test]
    fn key_set_accessor_returns_reference() {
        // Verify TotpService.key_set() is accessible for rotation endpoints.
        // We can't construct a full TotpService without PgPool, but we can
        // verify the EncryptionKeySet type is correct through the test helpers.
        let ks = test_key_set();
        assert_eq!(ks.current_version, 1);
        assert!(ks.previous.is_empty());

        // A value on the current key/version needs no re-encryption; the same
        // value read as an older version does.
        let (ct, nonce, version) = ks.encrypt(b"totp-secret").unwrap();
        assert!(ks.is_current(&ct, &nonce, version));
        assert!(!ks.is_current(&ct, &nonce, 0));
    }

    // -- argon2 recovery code hashing --

    #[test]
    fn hash_code_argon2_produces_phc_string() {
        let hash = TotpService::hash_code_argon2("ABCD1234").unwrap();
        assert!(hash.starts_with("$argon2id$"));
    }

    #[test]
    fn hash_code_argon2_unique_salts() {
        let hash1 = TotpService::hash_code_argon2("ABCD1234").unwrap();
        let hash2 = TotpService::hash_code_argon2("ABCD1234").unwrap();
        // Same input, different salts => different hashes
        assert_ne!(hash1, hash2);
    }

    // -- is_legacy_hash --

    #[test]
    fn is_legacy_hash_detects_sha256() {
        let sha256 = TotpService::hash_code("ABCD1234");
        assert!(TotpService::is_legacy_hash(&sha256));
    }

    #[test]
    fn is_legacy_hash_rejects_argon2() {
        let argon2_hash = TotpService::hash_code_argon2("ABCD1234").unwrap();
        assert!(!TotpService::is_legacy_hash(&argon2_hash));
    }

    // -- verify_code_against_hash --

    #[test]
    fn verify_against_legacy_sha256_hash() {
        let code = "ABCD1234";
        let hash = TotpService::hash_code(code);
        assert!(TotpService::verify_code_against_hash(code, &hash).unwrap());
        assert!(!TotpService::verify_code_against_hash("WRONG123", &hash).unwrap());
    }

    #[test]
    fn verify_against_argon2_hash() {
        let code = "ABCD1234";
        let hash = TotpService::hash_code_argon2(code).unwrap();
        assert!(TotpService::verify_code_against_hash(code, &hash).unwrap());
        assert!(!TotpService::verify_code_against_hash("WRONG123", &hash).unwrap());
    }

    // -- Setup token --

    fn live(
        stored: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        token: &str,
        now: DateTime<Utc>,
    ) -> bool {
        TotpService::setup_token_live(
            stored,
            expires_at,
            &TotpService::hash_setup_token(token),
            now,
        )
    }

    #[test]
    fn setup_token_hash_is_sha256_hex_and_never_the_token() {
        let token = generate_secure_token(32);
        // 32 bytes as unpadded base64url.
        assert_eq!(token.len(), 43);
        let hash = TotpService::hash_setup_token(&token);
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(hash, token);
        assert_eq!(hash, TotpService::hash_setup_token(&token));
    }

    #[test]
    fn fresh_matching_setup_token_is_live() {
        let now = Utc::now();
        let stored = TotpService::hash_setup_token("tok");
        assert!(live(
            Some(&stored),
            Some(now + Duration::minutes(15)),
            "tok",
            now
        ));
    }

    #[test]
    fn wrong_setup_token_is_refused() {
        let now = Utc::now();
        let stored = TotpService::hash_setup_token("tok");
        assert!(!live(
            Some(&stored),
            Some(now + Duration::minutes(15)),
            "other",
            now
        ));
        assert!(!live(
            Some(&stored),
            Some(now + Duration::minutes(15)),
            "",
            now
        ));
    }

    #[test]
    fn expired_setup_token_is_refused() {
        let now = Utc::now();
        let stored = TotpService::hash_setup_token("tok");
        assert!(!live(Some(&stored), Some(now), "tok", now));
        assert!(!live(
            Some(&stored),
            Some(now - Duration::seconds(1)),
            "tok",
            now
        ));
    }

    #[test]
    fn no_setup_in_progress_refuses_every_token() {
        let now = Utc::now();
        let stored = TotpService::hash_setup_token("tok");
        assert!(!live(None, Some(now + Duration::minutes(15)), "tok", now));
        assert!(!live(Some(&stored), None, "tok", now));
        assert!(!live(None, None, "", now));
    }
}
