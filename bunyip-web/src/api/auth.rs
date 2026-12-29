//! Typed auth/account calls. Endpoints that establish or clear a session return
//! the captured `Set-Cookie` strings (`Vec<String>`) so the handler can relay
//! them to the browser.

use serde_json::{json, Value};

use super::types::{
    AuthResponse, PaginatedResponse, RecoveryCodesResponse, SetupStatus, TrustedDeviceInfo,
    TwoFactorSetupResponse, TwoFactorStatusResponse, User,
};
use super::{decode_error, ok_data, parse, Api, ApiError, DECODE_ERROR_CODE, DECODE_ERROR_MESSAGE};

// SPEC-11.15.1
/// A page of the signed-in user's trusted devices.
/// The API returns a `PaginatedResponse<TrustedDeviceInfo>` inside the envelope.
pub async fn list_trusted_devices(
    api: &Api,
    cookie: Option<&str>,
    page: i64,
    per_page: i64,
) -> Result<PaginatedResponse<TrustedDeviceInfo>, ApiError> {
    parse(
        api.get(
            &format!("/users/me/trusted-devices?page={page}&per_page={per_page}"),
            cookie,
        )
        .await?,
    )
}

// SPEC-11.15.1
/// Revoke a single trusted device by id.
pub async fn revoke_trusted_device(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<(), ApiError> {
    let path = format!(
        "/users/me/trusted-devices/{}/revoke",
        urlencoding::encode(id)
    );
    let r = api.post(&path, cookie, None).await?;
    ok_data(&r).map(|_| ())
}

// User grew three Option<String> fields, pushing the size diff
// between the two variants over clippy's default threshold. The enum is
// constructed once per login attempt - boxing would change every call site
// for a non-issue. Allow the lint locally.
// SPEC-11.15.2
#[allow(clippy::large_enum_variant)]
pub enum LoginOutcome {
    SignedIn(User),
    TwoFactorRequired { challenge_token: String },
    // bunyip-api's suspicious-login approval gate
    // returns `{"requires_approval": true, "challenge_token": "..."}` with no
    // `user` field when it trips. Without this variant the response fell
    // through to the `AuthResponse` decode below and failed as a generic
    // `ApiError`, leaving the user with no way to complete sign-in.
    ApprovalRequired { challenge_token: String },
}

// SPEC-11.15.2
fn parse_login(path: &str, value: Value) -> Result<LoginOutcome, ApiError> {
    if value
        .get("requires_2fa")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let challenge_token = value
            .get("challenge_token")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        return Ok(LoginOutcome::TwoFactorRequired { challenge_token });
    }
    if value
        .get("requires_approval")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let challenge_token = value
            .get("challenge_token")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        return Ok(LoginOutcome::ApprovalRequired { challenge_token });
    }
    let auth: AuthResponse =
        serde_json::from_value(value).map_err(|e| decode_error::<AuthResponse>(path, &e))?;
    Ok(LoginOutcome::SignedIn(auth.user))
}

// --- session / boot ---------------------------------------------------------

// SPEC-11.15.3
pub async fn setup_status(api: &Api) -> Result<SetupStatus, ApiError> {
    parse(api.get("/auth/setup/status", None).await?)
}

// SPEC-11.15.3
pub async fn me(api: &Api, cookie: Option<&str>) -> Result<User, ApiError> {
    parse(api.get("/users/me", cookie).await?)
}

// SPEC-11.15.4
/// Returns the rotated `Set-Cookie`s on success.
pub async fn refresh(api: &Api, cookie: Option<&str>) -> Result<Vec<String>, ApiError> {
    let r = api.post("/auth/refresh", cookie, None).await?;
    if r.ok() {
        Ok(r.set_cookies)
    } else {
        Err(super::error_from(&r))
    }
}

// SPEC-11.15.5
pub async fn logout(api: &Api, cookie: Option<&str>) -> Result<Vec<String>, ApiError> {
    let r = api.post("/auth/logout", cookie, None).await?;
    Ok(r.set_cookies)
}

// --- login / passwordless ---------------------------------------------------

// SPEC-11.15.6
pub async fn login(
    api: &Api,
    cookie: Option<&str>,
    email: &str,
    password: &str,
    remember: bool,
) -> Result<(LoginOutcome, Vec<String>), ApiError> {
    let r = api
        .post(
            "/auth/login",
            cookie,
            Some(json!({ "email": email, "password": password, "remember": remember })),
        )
        .await?;
    let cookies = r.set_cookies.clone();
    let data = ok_data(&r)?.clone();
    Ok((parse_login("/auth/login", data)?, cookies))
}

// SPEC-11.15.7
pub async fn verify_2fa(
    api: &Api,
    cookie: Option<&str>,
    challenge_token: &str,
    code: &str,
) -> Result<(User, Vec<String>), ApiError> {
    let r = api
        .post(
            "/auth/2fa/verify",
            cookie,
            Some(json!({
                "challenge_token": challenge_token,
                "code": code,
            })),
        )
        .await?;
    let cookies = r.set_cookies.clone();
    let data = ok_data(&r)?.clone();
    let auth: AuthResponse = serde_json::from_value(data)
        .map_err(|e| decode_error::<AuthResponse>("/auth/2fa/verify", &e))?;
    Ok((auth.user, cookies))
}

// SPEC-11.15.7
/// Complete a login withheld by the suspicious-login approval gate
/// by posting the emailed code to `/auth/login-approval/verify`.
pub async fn verify_login_approval(
    api: &Api,
    cookie: Option<&str>,
    challenge_token: &str,
    code: &str,
) -> Result<(User, Vec<String>), ApiError> {
    let r = api
        .post(
            "/auth/login-approval/verify",
            cookie,
            Some(json!({
                "challenge_token": challenge_token,
                "code": code,
            })),
        )
        .await?;
    let cookies = r.set_cookies.clone();
    let data = ok_data(&r)?.clone();
    let auth: AuthResponse = serde_json::from_value(data)
        .map_err(|e| decode_error::<AuthResponse>("/auth/login-approval/verify", &e))?;
    Ok((auth.user, cookies))
}

// SPEC-11.15.8
pub async fn request_magic_link(api: &Api, email: &str) -> Result<(), ApiError> {
    let r = api
        .post("/auth/magic-link", None, Some(json!({ "email": email })))
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.15.6
pub async fn verify_magic_link(
    api: &Api,
    token: &str,
) -> Result<(LoginOutcome, Vec<String>), ApiError> {
    let r = api
        .post(
            "/auth/magic-link/verify",
            None,
            Some(json!({ "token": token })),
        )
        .await?;
    let cookies = r.set_cookies.clone();
    let data = ok_data(&r)?.clone();
    Ok((parse_login("/auth/magic-link/verify", data)?, cookies))
}

// SPEC-11.15.8
pub async fn request_password_reset(api: &Api, email: &str) -> Result<(), ApiError> {
    let r = api
        .post(
            "/auth/password-reset",
            None,
            Some(json!({ "email": email })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.15.8
pub async fn confirm_password_reset(
    api: &Api,
    token: &str,
    new_password: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            "/auth/password-reset/confirm",
            None,
            Some(json!({ "token": token, "new_password": new_password })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- registration / setup / invite -----------------------------------------

// SPEC-11.15.9
pub async fn register(
    api: &Api,
    email: &str,
    password: &str,
    honeypot: &str,
    signup_token: &str,
) -> Result<(User, Vec<String>), ApiError> {
    let r = api
        .post(
            "/auth/register",
            None,
            // Forward the honeypot + signup timing token so bunyip-api
            // can run its bot guard (when SIGNUP_BOT_GUARD_ENABLED is on).
            Some(json!({
                "email": email,
                "password": password,
                "contact_channel": honeypot,
                "signup_token": signup_token,
            })),
        )
        .await?;
    let cookies = r.set_cookies.clone();
    let auth: AuthResponse = parse(r)?;
    Ok((auth.user, cookies))
}

// SPEC-11.15.10
/// Fetch a signup timing-challenge token to embed in the register
/// form. Best-effort - on any failure returns `None` and the form embeds an
/// empty token (harmless while the bot guard is off; when on, the user just
/// reloads for a fresh one).
pub async fn register_challenge(api: &Api) -> Option<String> {
    // Fetch failures and body-shape failures used to be dropped
    // silently by `.ok()?`. Best-effort stays (the register form still
    // embeds an empty token and the bot guard, when on, nudges a reload),
    // but a warn log names the cause so a persistent fetch failure is not
    // invisible.
    let r = match api.get("/auth/register-challenge", None).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                status = e.status,
                "register_challenge: upstream fetch failed; form will embed an empty token"
            );
            return None;
        }
    };
    match ok_data(&r) {
        Ok(data) => data
            .get("token")
            .and_then(|t| t.as_str())
            .map(str::to_string),
        Err(e) => {
            tracing::warn!(status = e.status, "register_challenge: upstream body shape unexpected; form will embed an empty token");
            None
        }
    }
}

// SPEC-11.15.11
/// Returns `(maybe needs-password email, user, cookies)`. `Ok((Some(email), None, _))`
/// means the invite needs a password; `Ok((None, Some(user), cookies))` is a full sign-in.
pub async fn accept_invite(
    api: &Api,
    token: &str,
    password: Option<&str>,
) -> Result<(Option<String>, Option<User>, Vec<String>), ApiError> {
    let body = match password {
        Some(p) => json!({ "token": token, "password": p }),
        None => json!({ "token": token }),
    };
    let r = api.post("/auth/invite/accept", None, Some(body)).await?;
    let cookies = r.set_cookies.clone();
    let data = ok_data(&r)?.clone();
    if data
        .get("needs_password")
        .and_then(|b| b.as_bool())
        .unwrap_or(false)
    {
        // Missing / non-string email on the needs_password branch
        // used to collapse to empty; the handler then rendered an empty invite
        // form. Log + surface as decode error so the user sees "retry" rather
        // than a form with no email.
        match data
            .get("email")
            .and_then(|e| e.as_str())
            .filter(|s| !s.is_empty())
        {
            Some(email) => return Ok((Some(email.to_string()), None, cookies)),
            None => {
                tracing::error!(
                    endpoint = "/auth/invite/accept",
                    "needs_password=true without non-empty email"
                );
                return Err(ApiError {
                    status: 0,
                    code: DECODE_ERROR_CODE.into(),
                    message: DECODE_ERROR_MESSAGE.into(),
                    retry_after: None,
                    request_id: None,
                    bucket: None,
                });
            }
        }
    }
    let auth: AuthResponse = serde_json::from_value(data)
        .map_err(|e| decode_error::<AuthResponse>("/auth/invite/accept", &e))?;
    Ok((None, Some(auth.user), cookies))
}

// --- account / email / password --------------------------------------------

// SPEC-11.15.12
/// Persist optional first_name / last_name / phone via
/// `PUT /v1/users/me/profile`. Each arg follows the API contract:
/// - `Some("trimmed value")` -> write the value
/// - `Some("")` -> clear the column to NULL
/// - `None` -> leave the column unchanged (key absent in the JSON body)
pub async fn update_profile(
    api: &Api,
    cookie: Option<&str>,
    first_name: Option<&str>,
    last_name: Option<&str>,
    phone: Option<&str>,
) -> Result<(), ApiError> {
    let mut body = serde_json::Map::new();
    if let Some(v) = first_name {
        body.insert("first_name".into(), json!(v));
    }
    if let Some(v) = last_name {
        body.insert("last_name".into(), json!(v));
    }
    if let Some(v) = phone {
        body.insert("phone".into(), json!(v));
    }
    let r = api
        .put(
            "/users/me/profile",
            cookie,
            Some(serde_json::Value::Object(body)),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.15.13
/// Upload (or replace) the signed-in user's avatar. Relays the raw
/// bytes as a multipart file part to `POST /users/me/avatar`; the API sniffs the
/// real MIME from content, so the declared `mime` here is advisory. The API
/// re-validates type, size, and dimensions.
pub async fn upload_avatar(
    api: &Api,
    cookie: Option<&str>,
    filename: &str,
    mime: &str,
    bytes: Vec<u8>,
) -> Result<(), ApiError> {
    let part = reqwest::multipart::Part::bytes(bytes)
        .file_name(filename.to_string())
        .mime_str(mime)
        .map_err(|e| ApiError::network(format!("invalid avatar mime: {e}")))?;
    let form = reqwest::multipart::Form::new().part("avatar", part);
    let r = api.post_form("/users/me/avatar", cookie, form).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.15.13
/// Remove the signed-in user's avatar (`DELETE /users/me/avatar`).
pub async fn remove_avatar(api: &Api, cookie: Option<&str>) -> Result<(), ApiError> {
    let r = api.delete("/users/me/avatar", cookie, None).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.15.13
/// Stream the signed-in user's avatar bytes for the `/me/avatar` BFF
/// proxy. Returns the raw `reqwest::Response` (status/headers/body relayed by the
/// handler) so a same-origin `<img>` can load it with the session cookie.
pub async fn fetch_avatar(api: &Api, cookie: Option<&str>) -> Result<reqwest::Response, ApiError> {
    api.get_stream("/users/me/avatar", cookie).await
}

// SPEC-11.15.14
pub async fn change_password(
    api: &Api,
    cookie: Option<&str>,
    current: &str,
    new: &str,
    totp_code: &str,
) -> Result<(), ApiError> {
    let mut body = json!({ "current_password": current, "new_password": new });
    if !totp_code.is_empty() {
        body["totp_code"] = json!(totp_code);
    }
    let r = api.put("/users/me/password", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.15.15
/// Returns whether the API says re-login is required, plus any cleared cookies.
pub async fn request_email_change(
    api: &Api,
    cookie: Option<&str>,
    new_email: &str,
    current_password: &str,
    totp_code: &str,
) -> Result<(bool, Vec<String>), ApiError> {
    let mut body = json!({ "new_email": new_email });
    if !current_password.is_empty() {
        body["current_password"] = json!(current_password);
    }
    if !totp_code.is_empty() {
        body["totp_code"] = json!(totp_code);
    }
    let r = api.post("/users/me/email", cookie, Some(body)).await?;
    let cookies = r.set_cookies.clone();
    let data = ok_data(&r)?;
    let relogin = data
        .get("requires_relogin")
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    Ok((relogin, cookies))
}

// SPEC-11.15.15
pub async fn confirm_email_change(api: &Api, token: &str) -> Result<(), ApiError> {
    let r = api
        .post(
            "/users/me/email/confirm",
            None,
            Some(json!({ "token": token })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.15.16
/// Returns the granted membership tier string.
pub async fn confirm_email_verification(api: &Api, token: &str) -> Result<String, ApiError> {
    let r = api
        .post(
            "/users/me/email/verify/confirm",
            None,
            Some(json!({ "token": token })),
        )
        .await?;
    let data = ok_data(&r)?;
    decode_membership_tier(data, &r.request_id)
}

/// SPEC-11.15.16: return `membership_tier` verbatim, empty string included.
/// The api sends `""` when a verification succeeded but no plan has been
/// granted yet. An answer with no `membership_tier` field at all remains a
/// decode error: a 2xx missing the field is a deployment skew, and that is
/// what the earlier guard was for.
fn decode_membership_tier(
    data: &serde_json::Value,
    request_id: &Option<String>,
) -> Result<String, ApiError> {
    match data.get("membership_tier").and_then(|t| t.as_str()) {
        Some(tier) => Ok(tier.to_string()),
        None => {
            tracing::error!(
                endpoint = "/users/me/email/verify/confirm",
                "2xx response missing membership_tier string"
            );
            Err(ApiError {
                status: 0,
                code: DECODE_ERROR_CODE.into(),
                message: DECODE_ERROR_MESSAGE.into(),
                retry_after: None,
                request_id: request_id.clone(),
                bucket: None,
            })
        }
    }
}

// SPEC-11.15.16
pub async fn request_email_verification(api: &Api, cookie: Option<&str>) -> Result<(), ApiError> {
    let r = api.post("/users/me/email/verify", cookie, None).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.15.17
pub async fn delete_account(
    api: &Api,
    cookie: Option<&str>,
    password: &str,
    totp: Option<&str>,
) -> Result<Vec<String>, ApiError> {
    let body = match totp {
        Some(c) => json!({ "password": password, "totp_code": c }),
        None => json!({ "password": password }),
    };
    let r = api.delete("/users/me", cookie, Some(body)).await?;
    let cookies = r.set_cookies.clone();
    ok_data(&r)?;
    Ok(cookies)
}

// --- 2FA management ---------------------------------------------------------

// SPEC-11.15.18
/// Start setup behind the current password; the response carries
/// the one-time `setup_token` that confirm and resume require.
pub async fn setup_2fa(
    api: &Api,
    cookie: Option<&str>,
    current_password: &str,
) -> Result<TwoFactorSetupResponse, ApiError> {
    let body = json!({ "current_password": current_password });
    parse(api.post("/auth/2fa/setup", cookie, Some(body)).await?)
}

// SPEC-11.15.18
/// The same key again for a live setup token, to redraw the QR code
/// after a wrong code without minting a new secret.
pub async fn resume_2fa_setup(
    api: &Api,
    cookie: Option<&str>,
    setup_token: &str,
) -> Result<TwoFactorSetupResponse, ApiError> {
    let body = json!({ "setup_token": setup_token });
    parse(
        api.post("/auth/2fa/setup/resume", cookie, Some(body))
            .await?,
    )
}

// SPEC-11.15.18
pub async fn confirm_2fa(
    api: &Api,
    cookie: Option<&str>,
    code: &str,
    setup_token: &str,
) -> Result<RecoveryCodesResponse, ApiError> {
    let body = json!({ "code": code, "setup_token": setup_token });
    parse(api.post("/auth/2fa/confirm", cookie, Some(body)).await?)
}

// SPEC-11.15.18
pub async fn status_2fa(
    api: &Api,
    cookie: Option<&str>,
) -> Result<TwoFactorStatusResponse, ApiError> {
    parse(api.get("/auth/2fa/status", cookie).await?)
}

// SPEC-11.15.19
/// Begin an authenticator re-key (step-up: password + a current
/// code). Stages a new secret and returns its QR/secret; the old authenticator
/// keeps working until `confirm_rekey`.
pub async fn begin_rekey(
    api: &Api,
    cookie: Option<&str>,
    password: &str,
    totp_code: &str,
) -> Result<TwoFactorSetupResponse, ApiError> {
    let mut body = json!({ "password": password });
    if !totp_code.is_empty() {
        body["totp_code"] = json!(totp_code);
    }
    parse(api.post("/auth/2fa/rekey", cookie, Some(body)).await?)
}

// SPEC-11.15.19
/// Confirm the re-key with a code from the new authenticator; swaps
/// the pending secret in and returns fresh recovery codes.
pub async fn confirm_rekey(
    api: &Api,
    cookie: Option<&str>,
    code: &str,
) -> Result<RecoveryCodesResponse, ApiError> {
    parse(
        api.post(
            "/auth/2fa/rekey/confirm",
            cookie,
            Some(json!({ "code": code })),
        )
        .await?,
    )
}

// SPEC-11.15.19
pub async fn disable_2fa(
    api: &Api,
    cookie: Option<&str>,
    password: &str,
    totp_code: &str,
) -> Result<(), ApiError> {
    let mut body = json!({ "password": password });
    if !totp_code.is_empty() {
        body["totp_code"] = json!(totp_code);
    }
    let r = api.post("/auth/2fa/disable", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.15.19
pub async fn regenerate_recovery_codes(
    api: &Api,
    cookie: Option<&str>,
    password: &str,
) -> Result<RecoveryCodesResponse, ApiError> {
    parse(
        api.post(
            "/auth/2fa/recovery-codes",
            cookie,
            Some(json!({ "password": password })),
        )
        .await?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SPEC-11.15.16: an empty `membership_tier` returns `Ok("")`, not a
    /// decode error, so the post-verify page shows the success card for an
    /// address that verified before a plan was granted.
    #[test]
    fn decode_membership_tier_accepts_empty_string() {
        let value = json!({ "membership_tier": "" });
        let tier = decode_membership_tier(&value, &None).expect("empty tier decodes to Ok(\"\")");
        assert_eq!(tier, "");
    }

    /// A tier string with content returns verbatim.
    #[test]
    fn decode_membership_tier_accepts_named_tier() {
        let value = json!({ "membership_tier": "pro" });
        let tier = decode_membership_tier(&value, &None).expect("named tier decodes");
        assert_eq!(tier, "pro");
    }

    /// A 2xx body missing the field entirely is a deployment-skew decode
    /// error, not success: the earlier guard covered exactly this case and
    /// the SPEC-11.15.16 relaxation only widens the empty-string branch.
    #[test]
    fn decode_membership_tier_rejects_missing_field() {
        let value = json!({ "something_else": true });
        let request_id = Some("rq-1".to_string());
        let err = decode_membership_tier(&value, &request_id)
            .expect_err("missing field is a decode error");
        assert_eq!(err.code, DECODE_ERROR_CODE);
        assert_eq!(err.request_id.as_deref(), Some("rq-1"));
    }

    /// A non-string value (number, bool, null) also surfaces as a decode error.
    #[test]
    fn decode_membership_tier_rejects_non_string_field() {
        let value = json!({ "membership_tier": 42 });
        let err = decode_membership_tier(&value, &None).expect_err("non-string is a decode error");
        assert_eq!(err.code, DECODE_ERROR_CODE);
    }

    /// A `requires_approval` login response must decode as
    /// `LoginOutcome::ApprovalRequired`, not fall through to the `AuthResponse`
    /// decode and surface as a generic `ApiError`.
    #[test]
    fn parse_login_detects_requires_approval() {
        let value = json!({ "requires_approval": true, "challenge_token": "x" });
        let outcome = parse_login("/auth/login", value).expect("decodes without ApiError");
        match outcome {
            LoginOutcome::ApprovalRequired { challenge_token } => {
                assert_eq!(challenge_token, "x");
            }
            _ => panic!("expected ApprovalRequired"),
        }
    }
}
