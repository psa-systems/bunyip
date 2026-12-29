//! Admin API calls.

use serde_json::{json, Value};

use super::types::{
    AdminApplication, AdminApplicationList, AdminAuditLog, AdminFeatureToggle, AdminFeedbackDetail,
    AdminFeedbackSummary, AdminInvite, AdminIpBan, AdminRateLimit, AdminRateLimitConfig,
    AdminRateLimitHistory, AdminRateLimitOverviewEntry, AdminRateLimitWhitelistEntry,
    AdminStatsResponse, AdminUser, ApiVersion, AppDoc, ApplicationGroup, ApplicationGroupList,
    ArchivedFeedback, AutoBanConfigResponse, EmailConfigResponse, ErrorLogsResponse,
    FeedbackStatus, ImportSummary, IntegrationStatus, IntegrationStatusResponse, IpEnrichment,
    MailerSuppression, MirzamCheckResult, MirzamConfigResponse, MokoshConfigResponse,
    PaginatedResponse, PricingStatus, ProviderStatusAggregateResponse, RestoreReport,
    SeedTemplateInfo, SmtpTestResult, StripeConfigResponse, StripePermissionReport, StripePrice,
    StripeProduct, StripeWebhookEndpoint, SystemHealth, SystemHealthResponse, TestEmailResult,
    TierConfigResponse, UserEntitlement,
};
use super::{ok_data, parse, parse_bare, Api, ApiError};
use crate::util::urlenc;

// Percent-encode a path segment for an upstream URL. Wraps
// `urlencoding::encode` behind a `Display` input so Uuids, &str and &String
// all pass through one shape. axum percent-decodes `Path` params on the
// handler side, so an id containing `/` or `..` can otherwise re-target
// another upstream endpoint with the admin's own session; encoding every
// interpolated segment is defense in depth. The underlying encoder
// percent-escapes everything outside the unreserved RFC 3986 set, which
// is what path segments need.
fn enc<T: std::fmt::Display>(v: T) -> String {
    urlencoding::encode(&v.to_string()).into_owned()
}

// --- stats ------------------------------------------------------------------

// SPEC-11.17.1
pub async fn stats(api: &Api, cookie: Option<&str>) -> Result<AdminStatsResponse, ApiError> {
    parse(api.get("/admin/stats", cookie).await?)
}

// SPEC-11.17.1
/// System health: used by the dashboard for the dataset-freshness
/// card. Returns just the `health` block of `GET /v1/admin/health`.
pub async fn system_health(api: &Api, cookie: Option<&str>) -> Result<SystemHealth, ApiError> {
    let resp: SystemHealthResponse = parse(api.get("/admin/health", cookie).await?)?;
    Ok(resp.health)
}

// SPEC-11.17.1
/// The running build the bunyip-api process serves: version, short revision,
/// and the update-check status when configured. Fetched from the root-level
/// `GET /version` (NOT `/v1/version`), the same endpoint an operator would
/// `curl` by hand. A failed fetch is surfaced as "Unknown" by the caller.
///
/// `/version` answers with a bare `{version, revision, update}` body, NOT the
/// usual `{success, data, meta}` envelope, so [`parse_bare`] is the correct
/// decoder. With plain `parse` the `"data"` key is absent, the fallback is
/// `null`, and the healthy case decodes to an error, surfacing on the System
/// Status card as "the API's /version endpoint did not respond" when the API
/// is in fact up.
pub async fn api_version(api: &Api) -> Result<ApiVersion, ApiError> {
    parse_bare(api.get_root("/version").await?)
}

// SPEC-11.17.1
/// Per-integration status: the Configured / Unconfigured / Failing
/// list the admin System Status page renders. `GET /v1/admin/integrations`.
pub async fn integration_status(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<IntegrationStatus>, ApiError> {
    let resp: IntegrationStatusResponse = parse(api.get("/admin/integrations", cookie).await?)?;
    Ok(resp.integrations)
}

// SPEC-11.17.1
/// The suite provider-status aggregate: Bunyip's own state plus
/// every other application in the suite, and the discrepancies flagged across
/// them. `GET /v1/admin/providers/status`.
pub async fn provider_status(
    api: &Api,
    cookie: Option<&str>,
) -> Result<ProviderStatusAggregateResponse, ApiError> {
    parse(api.get("/admin/providers/status", cookie).await?)
}

// --- feedback ---------------------------------------------------------------

// SPEC-11.17.1
/// New-items count for the admin sidebar's Feedback badge: rows
/// with `status = 'new'` and not spam. `GET /v1/admin/feedback/new-count`. A
/// dedicated endpoint, so the sidebar reads one number rather than a page of
/// rows. An `Err` here is surfaced as the explicit "unavailable" marker, never
/// a silent zero.
pub async fn feedback_new_count(api: &Api, cookie: Option<&str>) -> Result<i64, ApiError> {
    #[derive(serde::Deserialize)]
    struct NewCount {
        count: i64,
    }
    let resp: NewCount = parse(api.get("/admin/feedback/new-count", cookie).await?)?;
    Ok(resp.count)
}

// --- users ------------------------------------------------------------------

// SPEC-11.17.2
#[allow(clippy::too_many_arguments)]
pub async fn users(
    api: &Api,
    cookie: Option<&str>,
    page: u32,
    page_size: u32,
    search: &str,
    // Soft-delete segment: "active" / "suspended" / "all".
    status: &str,
    // Empty `tier` / `None` `verified` = unfiltered.
    tier: &str,
    verified: Option<bool>,
    // Whitelisted sort column + direction ("asc" / "desc"); empty = server
    // default (newest-first).
    sort: &str,
    dir: &str,
) -> Result<PaginatedResponse<AdminUser>, ApiError> {
    let mut path = format!("/admin/users?page={page}&per_page={page_size}");
    if !search.is_empty() {
        path.push_str(&format!("&search={}", urlenc(search)));
    }
    // The API's `active` flag is tri-state: true = live only, false =
    // soft-deleted only, omitted = both ("All"). Send it
    // explicitly for active/suspended so the default page is not the "All"
    // view. Closed-set `{"active", "suspended", "all"}`; an
    // unknown value used to fall through to `active=true`, silently hiding
    // what the caller actually asked for. Now returns a decode-shaped
    // error so the caller can surface the bad input.
    match status {
        "active" => path.push_str("&active=true"),
        "suspended" => path.push_str("&active=false"),
        "all" => {}
        other => {
            return Err(ApiError {
                status: 400,
                code: "DECODE_ERROR".to_string(),
                message: format!(
                    "bunyip-web /admin/users: unknown status `{other}`; expected active / suspended / all"
                ),
                retry_after: None,
                request_id: None,
                bucket: None,
            });
        }
    }
    if !tier.is_empty() {
        path.push_str(&format!("&tier={}", urlenc(tier)));
    }
    if let Some(v) = verified {
        path.push_str(&format!("&verified={v}"));
    }
    if !sort.is_empty() {
        path.push_str(&format!("&sort={}&dir={}", urlenc(sort), urlenc(dir)));
    }
    parse(api.get(&path, cookie).await?)
}

// SPEC-11.17.3
pub async fn update_user_role(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
    role: &str,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/users/{}/role", enc(user_id)),
            cookie,
            Some(json!({ "role": role })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.3
/// Correct a user's email address. PUT /admin/users/{id}/email
/// with `{email, verified}`; the API normalizes + validates the address and
/// rejects a collision with another live account.
pub async fn update_user_email(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
    email: &str,
    verified: bool,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/users/{}/email", enc(user_id)),
            cookie,
            Some(json!({ "email": email, "verified": verified })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.3
/// Force-verify a user's email. POST /admin/users/{id}/email/verify.
pub async fn verify_user_email(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/users/{}/email/verify", enc(user_id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.3
/// Clear a user's two-factor authentication, letting a locked-out
/// user re-enrol. POST /admin/users/{id}/two-factor/reset.
pub async fn reset_user_two_factor(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/users/{}/two-factor/reset", enc(user_id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.3
pub async fn delete_user(api: &Api, cookie: Option<&str>, user_id: &str) -> Result<(), ApiError> {
    let r = api
        .delete(&format!("/admin/users/{}", enc(user_id)), cookie, None)
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.4
/// Hard-delete an application. The API gates this on the admin's password + 2FA
/// code (DELETE /admin/applications/{id} with a JSON body), so both are required
/// and an invalid value surfaces as a validation ApiError.
pub async fn delete_application(
    api: &Api,
    cookie: Option<&str>,
    app_id: &str,
    password: &str,
    totp_code: &str,
) -> Result<(), ApiError> {
    let r = api
        .delete(
            &format!("/admin/applications/{}", enc(app_id)),
            cookie,
            Some(json!({ "password": password, "totp_code": totp_code })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.3
/// Single-user details for the admin user-detail page. Wraps GET /admin/users/{id}.
pub async fn get_user(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
) -> Result<AdminUser, ApiError> {
    parse(
        api.get(&format!("/admin/users/{}", enc(user_id)), cookie)
            .await?,
    )
}

// SPEC-11.17.3
/// Soft-delete a user. (PUT /admin/users/{id}/status with active=false.)
pub async fn suspend_user(api: &Api, cookie: Option<&str>, user_id: &str) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/users/{}/status", enc(user_id)),
            cookie,
            Some(json!({ "active": false })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.3
/// Reactivate a suspended user. (PUT /admin/users/{id}/status with active=true.)
/// The API clears `deleted_at`; it 404s when the id is not a soft-deleted row
/// (already active or unknown), so reactivation cannot silently no-op.
pub async fn reactivate_user(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/users/{}/status", enc(user_id)),
            cookie,
            Some(json!({ "active": true })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.3
/// Admin-triggered password reset. The backend emails the user a reset link.
pub async fn admin_reset_password(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/users/{}/reset-password", enc(user_id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.4
/// Grant lifetime membership. Creates a $0 Stripe subscription on the backend
/// so invoices still flow. Gated on the acting admin's 2FA code,
/// the same as `set_user_tier`; the API returns a validation error on a
/// bad/absent code and makes no change.
pub async fn grant_lifetime(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
    totp_code: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/users/{}/lifetime", enc(user_id)),
            cookie,
            Some(json!({ "totp_code": totp_code })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.4
/// Revoke a previously-granted lifetime membership. Returns the user to the
/// standard tier with no active subscription. Gated on the acting
/// admin's 2FA code, same as `grant_lifetime`.
pub async fn revoke_lifetime(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
    totp_code: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/users/{}/lifetime/revoke", enc(user_id)),
            cookie,
            Some(json!({ "totp_code": totp_code })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.4
/// Move a member to any configured tier (lifetime, early adopter,
/// standard, free), gated on the acting admin's 2FA code. Wraps POST
/// /admin/users/{id}/tier. The API returns a validation error on a bad/absent
/// 2FA code, in which case nothing changes.
pub async fn set_user_tier(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
    tier: &str,
    totp_code: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/users/{}/tier", enc(user_id)),
            cookie,
            Some(json!({ "tier": tier, "totp_code": totp_code })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- memberships ------------------------------------------------------------
//
// The members-by-tier list fetch (`memberships`) was removed with
// the standalone Memberships page (tier + verified now live on the users list).
// The grant / revoke override actions below stay - they remain reachable via
// `/admin/memberships/{id}/grant|revoke`, which now redirect to the user detail.

// SPEC-11.17.5
/// Grant an admin-override membership (free tier, `membership_override_by` set
/// to the acting admin). Wraps POST /admin/memberships/grant.
pub async fn grant_membership(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            "/admin/memberships/grant",
            cookie,
            Some(json!({ "user_id": user_id })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.5
/// Revoke an admin-override membership: cancels status, resets tier to standard
/// and clears `membership_override_by`. Wraps POST /admin/memberships/revoke.
pub async fn revoke_membership(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            "/admin/memberships/revoke",
            cookie,
            Some(json!({ "user_id": user_id })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- applications -----------------------------------------------------------

// SPEC-11.17.6
pub async fn applications(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<AdminApplication>, ApiError> {
    let list: AdminApplicationList = parse(api.get("/admin/applications", cookie).await?)?;
    Ok(list.applications)
}

// SPEC-11.17.6
pub async fn update_application(
    api: &Api,
    cookie: Option<&str>,
    app_id: &str,
    body: Value,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/applications/{}", enc(app_id)),
            cookie,
            Some(body),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.6
pub async fn create_application(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api.post("/admin/applications", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.6
/// Set the display order of all applications from an explicit id list.
/// Wraps `PUT /v1/admin/applications/reorder`, which assigns each
/// id's sort_order from its index.
pub async fn reorder_applications(
    api: &Api,
    cookie: Option<&str>,
    ordered_ids: &[String],
) -> Result<(), ApiError> {
    let r = api
        .put(
            "/admin/applications/reorder",
            cookie,
            Some(json!({ "ordered_ids": ordered_ids })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.6
/// Assign an application to a group, or clear it (`group_id = null`).
pub async fn set_application_group(
    api: &Api,
    cookie: Option<&str>,
    app_id: &str,
    group_id: Option<&str>,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/applications/{}/group", enc(app_id)),
            cookie,
            Some(json!({ "group_id": group_id })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- application groups ------------------------------------------------------

// SPEC-11.17.7
pub async fn application_groups(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<ApplicationGroup>, ApiError> {
    let list: ApplicationGroupList = parse(api.get("/admin/application-groups", cookie).await?)?;
    Ok(list.groups)
}

// SPEC-11.17.7
pub async fn create_application_group(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api
        .post("/admin/application-groups", cookie, Some(body))
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.7
pub async fn update_application_group(
    api: &Api,
    cookie: Option<&str>,
    group_id: &str,
    body: Value,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/application-groups/{}", enc(group_id)),
            cookie,
            Some(body),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.7
pub async fn delete_application_group(
    api: &Api,
    cookie: Option<&str>,
    group_id: &str,
) -> Result<(), ApiError> {
    let r = api
        .delete(
            &format!("/admin/application-groups/{}", enc(group_id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- entitlements -----------------------------------------------------------

// SPEC-11.17.8
pub async fn list_user_entitlements(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
) -> Result<Vec<UserEntitlement>, ApiError> {
    parse(
        api.get(
            &format!("/admin/users/{}/entitlements", enc(user_id)),
            cookie,
        )
        .await?,
    )
}

// SPEC-11.17.8
pub async fn grant_user_entitlement(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
    slug: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/users/{}/entitlements", enc(user_id)),
            cookie,
            Some(json!({ "slug": slug })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.8
pub async fn revoke_user_entitlement(
    api: &Api,
    cookie: Option<&str>,
    user_id: &str,
    slug: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/users/{}/entitlements/revoke", enc(user_id)),
            cookie,
            Some(json!({ "slug": slug })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.6
pub async fn set_application_restricted(
    api: &Api,
    cookie: Option<&str>,
    slug: &str,
    requires_entitlement: bool,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/applications/{}/restricted", enc(slug)),
            cookie,
            Some(json!({ "requires_entitlement": requires_entitlement })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- audit logs -------------------------------------------------------------

// SPEC-11.17.9
/// Filter parameters the admin audit page carries.
/// Grouped into a struct so the helper signature does not grow a parameter
/// per field as new filters land.
#[derive(Debug, Default, Clone)]
pub struct AuditFilters<'a> {
    pub user_id: Option<&'a str>,
    pub action: Option<&'a str>,
    pub severity: Option<&'a str>,
    pub since: Option<&'a str>,
    pub q: Option<&'a str>,
}

// SPEC-11.17.9
pub async fn audit_logs(
    api: &Api,
    cookie: Option<&str>,
    page: u32,
    page_size: u32,
    admin_only: bool,
    filters: AuditFilters<'_>,
) -> Result<PaginatedResponse<AdminAuditLog>, ApiError> {
    let mut path = format!("/admin/audit-logs?page={page}&per_page={page_size}");
    if admin_only {
        path.push_str("&admin_only=true");
    }
    if let Some(uid) = filters.user_id {
        path.push_str(&format!("&user_id={}", urlenc(uid)));
    }
    if let Some(action) = filters.action {
        path.push_str(&format!("&action={}", urlenc(action)));
    }
    if let Some(severity) = filters.severity {
        path.push_str(&format!("&severity={}", urlenc(severity)));
    }
    if let Some(since) = filters.since {
        path.push_str(&format!("&since={}", urlenc(since)));
    }
    if let Some(q) = filters.q {
        path.push_str(&format!("&q={}", urlenc(q)));
    }
    parse(api.get(&path, cookie).await?)
}

// --- error log -------------------------------------------------------------

// SPEC-11.17.10
/// Fetch the in-memory error-log ring buffer, optionally filtered to one
/// category. Newest-first; the buffer is bounded so no pagination is needed.
pub async fn error_logs(
    api: &Api,
    cookie: Option<&str>,
    category: Option<&str>,
) -> Result<ErrorLogsResponse, ApiError> {
    let path = match category {
        Some(c) if !c.is_empty() => format!("/admin/logs?category={}", urlenc(c)),
        _ => "/admin/logs".to_string(),
    };
    parse(api.get(&path, cookie).await?)
}

// --- seed data import ----------------------------------------------

// SPEC-11.17.11
/// Load a canonical seed file through the API's shared loader. The file is a
/// pre-parsed JSON value (the web handler validates it is JSON first). Export
/// is a direct download via `Api::get_stream`, so it needs no client method.
pub async fn import_seed(
    api: &Api,
    cookie: Option<&str>,
    file: Value,
) -> Result<ImportSummary, ApiError> {
    parse(api.post("/admin/seed/import", cookie, Some(file)).await?)
}

// SPEC-11.17.11
/// List the embedded seed templates for the first-run setup picker.
/// Wraps `GET /v1/admin/seed/templates`, whose `data` is a bare array.
pub async fn seed_templates(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<SeedTemplateInfo>, ApiError> {
    parse(api.get("/admin/seed/templates", cookie).await?)
}

// SPEC-11.17.11
/// Load a named embedded template through the API loader. Sends the
/// name as the `?template=` query with no body; the API 400s an unknown name.
pub async fn import_seed_template(
    api: &Api,
    cookie: Option<&str>,
    name: &str,
) -> Result<ImportSummary, ApiError> {
    let path = format!("/admin/seed/import?template={}", urlenc(name));
    parse(api.post(&path, cookie, None).await?)
}

// --- IP auto-bans ----------------------------------------------------------

// SPEC-11.17.12
/// List the currently-active IP auto-bans (IP, reason, strikes, banned-at,
/// expires-at). Wraps `GET /v1/admin/ip-bans`, whose `data` is a
/// bare array of ban objects.
pub async fn ip_bans(api: &Api, cookie: Option<&str>) -> Result<Vec<AdminIpBan>, ApiError> {
    parse(api.get("/admin/ip-bans", cookie).await?)
}

// SPEC-11.17.12
/// Advisory ASN / VPN enrichment for `ip`. Wraps
/// `GET /v1/admin/ip-enrichment?ip=<addr>`, which returns no data (mapped to
/// `Ok(None)`) when enrichment is unavailable: no dataset configured, a
/// private/reserved address, or an address the dataset does not know.
pub async fn ip_enrichment(
    api: &Api,
    cookie: Option<&str>,
    ip: &str,
) -> Result<Option<IpEnrichment>, ApiError> {
    parse(
        api.get(&format!("/admin/ip-enrichment?ip={}", urlenc(ip)), cookie)
            .await?,
    )
}

// SPEC-11.17.12
/// Ban `ip` by hand for `duration_secs` with `reason`. Wraps
/// `POST /v1/admin/ip-bans`, which is super-admin-only and audits the ban; a
/// non-super-admin gets a 403 that surfaces as a permission ApiError.
pub async fn create_ip_ban(
    api: &Api,
    cookie: Option<&str>,
    ip: &str,
    reason: &str,
    duration_secs: i64,
) -> Result<(), ApiError> {
    let r = api
        .post(
            "/admin/ip-bans",
            cookie,
            Some(json!({ "ip": ip, "reason": reason, "duration_secs": duration_secs })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.12
/// Lift the auto-ban for `ip`, effective on the next request. Wraps
/// `DELETE /v1/admin/ip-bans/{ip}`; the API audits the lift and
/// 404s when the IP was not banned. `ip` is percent-encoded into the path so an
/// IPv6 address (with `:`) is a single safe path segment.
pub async fn unban_ip(api: &Api, cookie: Option<&str>, ip: &str) -> Result<(), ApiError> {
    let r = api
        .delete(&format!("/admin/ip-bans/{}", urlenc(ip)), cookie, None)
        .await?;
    ok_data(&r).map(|_| ())
}

// --- admin invites ---------------------------------------------------------

// SPEC-11.17.13
/// Filter parameters for the admin invites list.
#[derive(Debug, Default, Clone)]
pub struct InviteFilters<'a> {
    pub status: Option<&'a str>,
    pub email: Option<&'a str>,
}

// SPEC-11.17.13
/// List pending/past admin invites. Wraps `GET /v1/admin/invites`, paginated.
pub async fn admin_invites(
    api: &Api,
    cookie: Option<&str>,
    page: u32,
    per_page: u32,
    filters: InviteFilters<'_>,
) -> Result<PaginatedResponse<AdminInvite>, ApiError> {
    let mut path = format!("/admin/invites?page={page}&per_page={per_page}");
    if let Some(status) = filters.status {
        path.push_str(&format!("&status={}", urlenc(status)));
    }
    if let Some(email) = filters.email {
        path.push_str(&format!("&email={}", urlenc(email)));
    }
    parse(api.get(&path, cookie).await?)
}

// SPEC-11.17.13
/// Invite `email` as an admin. Wraps `POST /v1/admin/invites`, which emails the
/// invite link and revokes any prior pending invite for the same address.
pub async fn create_admin_invite(
    api: &Api,
    cookie: Option<&str>,
    email: &str,
) -> Result<(), ApiError> {
    let r = api
        .post("/admin/invites", cookie, Some(json!({ "email": email })))
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.13
/// Revoke a pending admin invite. Wraps `DELETE /v1/admin/invites/{invite_id}`.
pub async fn revoke_admin_invite(
    api: &Api,
    cookie: Option<&str>,
    invite_id: &str,
) -> Result<(), ApiError> {
    let r = api
        .delete(
            &format!("/admin/invites/{}", urlenc(invite_id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- mailer suppressions ---------------------------------------------------

// SPEC-11.17.14
/// List suppressed addresses, newest first. Wraps
/// `GET /v1/admin/mailer-suppressions`, paginated.
pub async fn list_mailer_suppressions(
    api: &Api,
    cookie: Option<&str>,
    page: u32,
    per_page: u32,
) -> Result<PaginatedResponse<MailerSuppression>, ApiError> {
    parse(
        api.get(
            &format!("/admin/mailer-suppressions?page={page}&per_page={per_page}"),
            cookie,
        )
        .await?,
    )
}

// SPEC-11.17.14
/// Lift a suppression so `address` can be mailed again. Wraps
/// `DELETE /v1/admin/mailer-suppressions/{address}`, which 404s when the
/// address was not suppressed.
pub async fn delete_mailer_suppression(
    api: &Api,
    cookie: Option<&str>,
    address: &str,
) -> Result<(), ApiError> {
    let r = api
        .delete(
            &format!("/admin/mailer-suppressions/{}", urlenc(address)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- rate limits -----------------------------------------------------------

// SPEC-11.17.15
/// List the currently-active throttles (user/IP, action, count/cap, window
/// start, retry-in), each resolved to a user where possible. Wraps
/// `GET /v1/admin/rate-limits`, which paginates the unified list;
/// the API's page-size query param is `per_page`.
pub async fn rate_limits(
    api: &Api,
    cookie: Option<&str>,
    page: u32,
    per_page: u32,
) -> Result<PaginatedResponse<AdminRateLimit>, ApiError> {
    parse(
        api.get(
            &format!("/admin/rate-limits?page={page}&per_page={per_page}"),
            cookie,
        )
        .await?,
    )
}

// SPEC-11.17.15
/// Clear one active throttle so the affected user/IP can act again immediately.
/// Wraps `POST /v1/admin/rate-limits/reset`; `action` and `key` are
/// exactly the identifiers `rate_limits` returns for the row. The API audits the
/// reset and 400s on an unknown action, which surfaces as a validation ApiError.
pub async fn reset_rate_limit(
    api: &Api,
    cookie: Option<&str>,
    action: &str,
    key: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            "/admin/rate-limits/reset",
            cookie,
            Some(json!({ "action": action, "key": key })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.15
/// List every row in the rate-limit whitelist. Wraps
/// `GET /v1/admin/rate-limits/whitelist`, whose `data` is a bare array.
pub async fn rate_limit_whitelist(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<AdminRateLimitWhitelistEntry>, ApiError> {
    parse(api.get("/admin/rate-limits/whitelist", cookie).await?)
}

// SPEC-11.17.15
/// Add a `(kind, value)` pair to the whitelist. Wraps
/// `POST /v1/admin/rate-limits/whitelist`. The API audits the add and
/// 400s on an unknown `kind`.
pub async fn add_rate_limit_whitelist(
    api: &Api,
    cookie: Option<&str>,
    kind: &str,
    value: &str,
    reason: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            "/admin/rate-limits/whitelist",
            cookie,
            Some(json!({ "kind": kind, "value": value, "reason": reason })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.15
/// Delete one whitelist row by id. Wraps
/// `DELETE /v1/admin/rate-limits/whitelist/{id}`. The API audits the
/// removal and 404s on an unknown id.
pub async fn delete_rate_limit_whitelist(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<(), ApiError> {
    let r = api
        .delete(
            &format!("/admin/rate-limits/whitelist/{}", urlenc(id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.15
/// Past throttle events the admin page shows beside the active list. Wraps
/// `GET /v1/admin/rate-limits/history`; `since` is clamped to the 24h
/// retention floor on the API, so an older value is quietly bounded.
pub async fn rate_limit_history(
    api: &Api,
    cookie: Option<&str>,
    since: Option<&str>,
    limit: Option<u32>,
) -> Result<Vec<AdminRateLimitHistory>, ApiError> {
    // The earlier builder always started with `?` and appended
    // `&` after each parameter, leaving a trailing `?` or `&` when all
    // parameters were absent / the last one was present. Build the parts
    // first and join cleanly so no trailing separator reaches the API.
    let mut params: Vec<String> = Vec::new();
    if let Some(s) = since {
        params.push(format!("since={}", urlenc(s)));
    }
    if let Some(l) = limit {
        params.push(format!("limit={l}"));
    }
    let path = if params.is_empty() {
        String::from("/admin/rate-limits/history")
    } else {
        format!("/admin/rate-limits/history?{}", params.join("&"))
    };
    parse(api.get(&path, cookie).await?)
}

// SPEC-11.17.15
/// Traffic + Close-to-the-Limit rows for every `RateLimitConfig::ALL`
/// action, batched into one call. Wraps
/// `GET /v1/admin/rate-limits/overview`; `window` is one of `1h`, `6h`, `1d`.
/// Replaces the admin page's prior per-action `rate_limit_traffic` +
/// `rate_limit_approaching` fan-out (41 ADMIN_DIAGNOSTICS-budgeted calls per
/// render) with a single call.
pub async fn rate_limit_overview(
    api: &Api,
    cookie: Option<&str>,
    window: &str,
    threshold: f64,
    limit: u32,
) -> Result<Vec<AdminRateLimitOverviewEntry>, ApiError> {
    parse(
        api.get(
            &format!(
                "/admin/rate-limits/overview?window={}&threshold={}&limit={}",
                urlenc(window),
                threshold,
                limit
            ),
            cookie,
        )
        .await?,
    )
}

// --- rate-limit configuration ----------------------------------------------

// SPEC-11.17.16
/// The configured cap/window for every known rate-limit action, marking which
/// ones a persisted override is in force for. Wraps
/// `GET /v1/admin/rate-limit-configs`, whose `data` is a bare array.
pub async fn rate_limit_configs(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<AdminRateLimitConfig>, ApiError> {
    parse(api.get("/admin/rate-limit-configs", cookie).await?)
}

// SPEC-11.17.16
/// Create or update the persisted override for `action`. Wraps
/// `PUT /v1/admin/rate-limit-configs/{action}`, which is super-admin-only,
/// audits the change and 400s on an unknown action or out-of-range values.
pub async fn set_rate_limit_config(
    api: &Api,
    cookie: Option<&str>,
    action: &str,
    max_requests: i32,
    window_seconds: i64,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/rate-limit-configs/{}", urlenc(action)),
            cookie,
            Some(json!({ "max_requests": max_requests, "window_seconds": window_seconds })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.17
/// Every registered feature toggle. Wraps
/// `GET /v1/admin/feature-toggles`, open to any admin.
pub async fn feature_toggles(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<AdminFeatureToggle>, ApiError> {
    parse(api.get("/admin/feature-toggles", cookie).await?)
}

// SPEC-11.17.17
/// Flip one feature toggle. Wraps `PUT /v1/admin/feature-toggles/{key}`, which
/// is super-admin-only, audits the change and 404s on an unknown key.
pub async fn set_feature_toggle(
    api: &Api,
    cookie: Option<&str>,
    key: &str,
    enabled: bool,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/feature-toggles/{}", urlenc(key)),
            cookie,
            Some(json!({ "enabled": enabled })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.16
/// Drop the persisted override for `action`, reverting it to the bootstrap
/// default. Wraps `DELETE /v1/admin/rate-limit-configs/{action}`, which 404s
/// when no override was in force.
pub async fn delete_rate_limit_config(
    api: &Api,
    cookie: Option<&str>,
    action: &str,
) -> Result<(), ApiError> {
    let r = api
        .delete(
            &format!("/admin/rate-limit-configs/{}", urlenc(action)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- feedback ---------------------------------------------------------------

// SPEC-11.17.18
/// Filter parameters for the admin feedback list. Grouped so
/// adding a filter does not reshape every call site.
#[derive(Debug, Default, Clone)]
pub struct FeedbackFilters<'a> {
    pub tag: Option<&'a str>,
    pub has_attachment: Option<bool>,
    pub has_response: Option<bool>,
    pub q: Option<&'a str>,
}

// SPEC-11.17.18
/// Feedback list bucketed by admin tab. Bucket strings map
/// 1:1 to the API's accepted set: `active` (default, excludes closed +
/// spam), `closed` (closed and not spam), `spam` (is_spam=true, any
/// status). The `archive` view has its own endpoint.
///
/// Additionally filters by tag / has_attachment /
/// has_response / q (text search).
pub async fn feedback(
    api: &Api,
    cookie: Option<&str>,
    page: u32,
    page_size: u32,
    bucket: &str,
    filters: FeedbackFilters<'_>,
) -> Result<PaginatedResponse<AdminFeedbackSummary>, ApiError> {
    let mut path = format!(
        "/admin/feedback?page={page}&per_page={page_size}&bucket={}",
        enc(bucket)
    );
    if let Some(tag) = filters.tag {
        path.push_str(&format!("&tag={}", urlenc(tag)));
    }
    if let Some(has_attachment) = filters.has_attachment {
        path.push_str(&format!("&has_attachment={has_attachment}"));
    }
    if let Some(has_response) = filters.has_response {
        path.push_str(&format!("&has_response={has_response}"));
    }
    if let Some(q) = filters.q {
        path.push_str(&format!("&q={}", urlenc(q)));
    }
    parse(api.get(&path, cookie).await?)
}

// SPEC-11.17.18
pub async fn update_feedback_status(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
    status: FeedbackStatus,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/feedback/{}/status", enc(id)),
            cookie,
            Some(json!({ "status": status.as_str() })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.18
pub async fn feedback_detail(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<AdminFeedbackDetail, ApiError> {
    parse(
        api.get(&format!("/admin/feedback/{}", enc(id)), cookie)
            .await?,
    )
}

// SPEC-11.17.18
/// POST `/v1/admin/feedback/{id}/respond` with `{response, status?}`. When
/// `status` is `None` the API defaults the row to `Responded`; we pass the
/// explicit `Responded` for clarity. The bunyip-api handler sends an email
/// to the original submitter when they left an email address.
pub async fn respond_to_feedback(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
    response: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/feedback/{}/respond", enc(id)),
            cookie,
            Some(json!({
                "response": response,
                "status": FeedbackStatus::Responded.as_str(),
            })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.18
pub async fn feedback_archive(
    api: &Api,
    cookie: Option<&str>,
    page: u32,
    page_size: u32,
) -> Result<PaginatedResponse<ArchivedFeedback>, ApiError> {
    parse(
        api.get(
            &format!("/admin/feedback/archive?page={page}&per_page={page_size}"),
            cookie,
        )
        .await?,
    )
}

// SPEC-11.17.18
pub async fn restore_feedback(
    api: &Api,
    cookie: Option<&str>,
    archive_id: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/feedback/archive/{}/restore", enc(archive_id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.18
/// Flip `is_spam` to TRUE.
pub async fn mark_feedback_spam(api: &Api, cookie: Option<&str>, id: &str) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/feedback/{}/mark-spam", enc(id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.18
/// Flip `is_spam` back to FALSE (false-positive recovery).
pub async fn unmark_feedback_spam(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/feedback/{}/unmark-spam", enc(id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.18
/// Hard delete. Writes a `FeedbackDeleted` audit row on the
/// API; the row is unrecoverable after this returns.
pub async fn delete_feedback(api: &Api, cookie: Option<&str>, id: &str) -> Result<(), ApiError> {
    let r = api
        .delete(&format!("/admin/feedback/{}", enc(id)), cookie, None)
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.18
/// Move a single row from `feedback` to `feedback_archive`.
/// Reversible via the existing archive-restore endpoint.
pub async fn archive_feedback(api: &Api, cookie: Option<&str>, id: &str) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/feedback/{}/archive", enc(id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- stripe + tier config ---------------------------------------------------

// SPEC-11.17.19
pub async fn stripe_config(
    api: &Api,
    cookie: Option<&str>,
) -> Result<StripeConfigResponse, ApiError> {
    parse(api.get("/admin/stripe", cookie).await?)
}

// SPEC-11.17.19
pub async fn update_stripe_config(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api.put("/admin/stripe", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// --- stripe products + prices ----------------------------------------------

// SPEC-11.17.19
pub async fn list_stripe_products(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<StripeProduct>, ApiError> {
    parse(api.get("/admin/stripe/products", cookie).await?)
}

// SPEC-11.17.19
pub async fn create_stripe_product(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api
        .post("/admin/stripe/products", cookie, Some(body))
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.19
pub async fn archive_stripe_product(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<(), ApiError> {
    let r = api
        .delete(&format!("/admin/stripe/products/{}", enc(id)), cookie, None)
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.19
/// Edit a product's name/description in place (PUT). The body carries
/// name + description only, never `active` (lifecycle is owned by
/// archive/unarchive) or `metadata` (so the Stripe app-tag survives the update).
pub async fn update_stripe_product(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
    body: Value,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/stripe/products/{}", enc(id)),
            cookie,
            Some(body),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.19
/// Restore an archived product (`active = true`). POST, no body.
pub async fn unarchive_stripe_product(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/stripe/products/{}/unarchive", enc(id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.19
pub async fn list_stripe_prices(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<StripePrice>, ApiError> {
    parse(api.get("/admin/stripe/prices", cookie).await?)
}

// SPEC-11.17.19
pub async fn create_stripe_price(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api.post("/admin/stripe/prices", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.19
pub async fn archive_stripe_price(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<(), ApiError> {
    let r = api
        .delete(&format!("/admin/stripe/prices/{}", enc(id)), cookie, None)
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.19
/// Restore an archived price (`active = true`). POST, no body.
pub async fn unarchive_stripe_price(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/stripe/prices/{}/unarchive", enc(id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.19
/// Replace a price. Stripe prices are immutable in amount, currency
/// and interval, so changing what a plan costs is a create-plus-archive that also
/// repoints bunyip's own references; the API owns that orchestration. POST, body
/// carries the new amount/currency/interval.
pub async fn replace_stripe_price(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
    body: Value,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/stripe/prices/{}/replace", enc(id)),
            cookie,
            Some(body),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// --- stripe webhook endpoints -------------------------------------

// SPEC-11.17.19
pub async fn list_stripe_webhooks(
    api: &Api,
    cookie: Option<&str>,
) -> Result<Vec<StripeWebhookEndpoint>, ApiError> {
    parse(api.get("/admin/stripe/webhooks", cookie).await?)
}

// SPEC-11.17.19
/// Returns the created endpoint, whose `secret` (the signing secret) is present
/// exactly once here so the caller can show it for the admin to copy.
pub async fn create_stripe_webhook(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<StripeWebhookEndpoint, ApiError> {
    parse(
        api.post("/admin/stripe/webhooks", cookie, Some(body))
            .await?,
    )
}

// SPEC-11.17.19
pub async fn delete_stripe_webhook(
    api: &Api,
    cookie: Option<&str>,
    id: &str,
) -> Result<(), ApiError> {
    let r = api
        .delete(&format!("/admin/stripe/webhooks/{}", enc(id)), cookie, None)
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.19
/// Run the Stripe key permission self-test. Read-only.
pub async fn check_stripe_permissions(
    api: &Api,
    cookie: Option<&str>,
) -> Result<StripePermissionReport, ApiError> {
    parse(api.get("/admin/stripe/permissions", cookie).await?)
}

// SPEC-11.17.20
pub async fn email_config(
    api: &Api,
    cookie: Option<&str>,
) -> Result<EmailConfigResponse, ApiError> {
    parse(api.get("/admin/email", cookie).await?)
}

// SPEC-11.17.20
pub async fn update_email_config(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api.put("/admin/email", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.20
/// The Mirzam integration settings.
pub async fn mirzam_config(
    api: &Api,
    cookie: Option<&str>,
) -> Result<MirzamConfigResponse, ApiError> {
    parse(api.get("/admin/mirzam", cookie).await?)
}

// SPEC-11.17.20
/// Replace the Mirzam settings; an empty `api_token` keeps the
/// stored token.
pub async fn update_mirzam_config(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api.put("/admin/mirzam", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.20
/// The Mokosh host settings.
pub async fn mokosh_config(
    api: &Api,
    cookie: Option<&str>,
) -> Result<MokoshConfigResponse, ApiError> {
    parse(api.get("/admin/mokosh", cookie).await?)
}

// SPEC-11.17.20
/// Replace the Mokosh client id; an empty `google_client_secret`
/// keeps the stored secret, and a changed id needs `confirm_client_id_change`.
pub async fn update_mokosh_config(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api.put("/admin/mokosh", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.20
/// Check both saved lists against Mirzam. A reached-but-failing
/// Mirzam is a 200 with `ok: false`; missing settings are a 400 `ApiError`.
pub async fn check_mirzam_connection(
    api: &Api,
    cookie: Option<&str>,
) -> Result<MirzamCheckResult, ApiError> {
    parse(api.post("/admin/mirzam/check", cookie, None).await?)
}

// SPEC-11.17.20
/// Read the system-config YAML values for the admin settings page.
pub async fn system_config(
    api: &Api,
    cookie: Option<&str>,
) -> Result<crate::api::types::SystemConfigResponse, ApiError> {
    parse(api.get("/admin/system-config", cookie).await?)
}

// SPEC-11.17.20
/// Write the edited system-config values back to the YAML file.
pub async fn update_system_config(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api.put("/admin/system-config", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.20
/// Run the SMTP "Test connection" probe against the saved config.
/// The API returns 200 with `{ ok, stage, message }` for a reached target
/// (pass or fail); a non-2xx (e.g. 429 rate limit) becomes an `ApiError`.
pub async fn test_email_config(
    api: &Api,
    cookie: Option<&str>,
) -> Result<SmtpTestResult, ApiError> {
    parse(api.post("/admin/email/test", cookie, None).await?)
}

// SPEC-11.17.20
/// Send a real test message through the saved SMTP settings to the
/// signed-in admin's own address. The API returns 200 with `{ ok, message }`
/// for an attempted send (pass or fail); a non-2xx (e.g. 429 rate limit)
/// becomes an `ApiError`. No body: the recipient is never client-supplied.
pub async fn send_test_email(api: &Api, cookie: Option<&str>) -> Result<TestEmailResult, ApiError> {
    parse(api.post("/admin/email/test-send", cookie, None).await?)
}

// SPEC-11.17.21
/// POST an uploaded account backup bundle to the restore endpoint
/// and return the resulting report. `bundle` is the parsed JSON of the file the
/// admin uploaded.
pub async fn restore_account(
    api: &Api,
    cookie: Option<&str>,
    bundle: Value,
) -> Result<RestoreReport, ApiError> {
    parse(api.post("/account/restore", cookie, Some(bundle)).await?)
}

// SPEC-11.17.20
pub async fn tier_config(api: &Api, cookie: Option<&str>) -> Result<TierConfigResponse, ApiError> {
    parse(api.get("/admin/tier-config", cookie).await?)
}

// SPEC-11.17.20
/// What the public `/pricing` resolve produced, and why anything is
/// missing. Bypasses the pricing cache on the API side, so it answers for the
/// mapping as it stands now.
pub async fn pricing_status(api: &Api, cookie: Option<&str>) -> Result<PricingStatus, ApiError> {
    parse(api.get("/admin/pricing/status", cookie).await?)
}

// SPEC-11.17.20
pub async fn update_tier_config(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api.put("/admin/tier-config", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.20
/// Combined write of the six fields the admin's "Tiers & Slots" form
/// owns. Replaces the sequential `update_tier_config` + `update_stripe_config`
/// pair; either write failing rolls the whole save back on the api side.
pub async fn update_tier_settings(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api.put("/admin/tier-settings", cookie, Some(body)).await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.20
pub async fn auto_ban_config(
    api: &Api,
    cookie: Option<&str>,
) -> Result<AutoBanConfigResponse, ApiError> {
    parse(api.get("/admin/auto-ban-config", cookie).await?)
}

// SPEC-11.17.20
pub async fn update_auto_ban_config(
    api: &Api,
    cookie: Option<&str>,
    body: Value,
) -> Result<(), ApiError> {
    let r = api
        .put("/admin/auto-ban-config", cookie, Some(body))
        .await?;
    ok_data(&r).map(|_| ())
}

// --- application docs (admin authoring) ------------------------------------

// SPEC-11.17.22
/// Admin: all documentation pages for an app (full rows, ordered).
pub async fn app_docs(
    api: &Api,
    cookie: Option<&str>,
    app_id: &str,
) -> Result<Vec<AppDoc>, ApiError> {
    parse(
        api.get(&format!("/admin/applications/{}/docs", enc(app_id)), cookie)
            .await?,
    )
}

// SPEC-11.17.22
/// Admin: create a documentation page for an app.
pub async fn create_app_doc(
    api: &Api,
    cookie: Option<&str>,
    app_id: &str,
    slug: &str,
    title: &str,
    body: &str,
    sort_order: i32,
) -> Result<(), ApiError> {
    let r = api
        .post(
            &format!("/admin/applications/{}/docs", enc(app_id)),
            cookie,
            Some(json!({ "slug": slug, "title": title, "body": body, "sort_order": sort_order })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.22
/// Admin: update a documentation page.
pub async fn update_app_doc(
    api: &Api,
    cookie: Option<&str>,
    doc_id: &str,
    slug: &str,
    title: &str,
    body: &str,
    sort_order: i32,
) -> Result<(), ApiError> {
    let r = api
        .put(
            &format!("/admin/application-docs/{}", enc(doc_id)),
            cookie,
            Some(json!({ "slug": slug, "title": title, "body": body, "sort_order": sort_order })),
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// SPEC-11.17.22
/// Admin: delete a documentation page.
pub async fn delete_app_doc(api: &Api, cookie: Option<&str>, doc_id: &str) -> Result<(), ApiError> {
    let r = api
        .delete(
            &format!("/admin/application-docs/{}", enc(doc_id)),
            cookie,
            None,
        )
        .await?;
    ok_data(&r).map(|_| ())
}

// Settings-archive import (preview/apply).
pub async fn settings_archive_import(
    api: &Api,
    cookie: Option<&str>,
    archive: &Value,
    passphrase: &str,
    dry_run: bool,
) -> Result<Value, ApiError> {
    let body = json!({
        "archive": archive,
        "passphrase": passphrase,
        "dry_run": dry_run,
    });
    let r = api
        .post("/admin/settings-archive/import", cookie, Some(body))
        .await?;
    handle_settings_archive_import_response(&r)
}

// Split out of `settings_archive_import` so the response-decoding branch
// (partial-apply 500 vs. generic failure) is unit-testable against a
// constructed `Resp` without a real HTTP round trip.
fn handle_settings_archive_import_response(r: &super::Resp) -> Result<Value, ApiError> {
    if r.ok() {
        return ok_data(r).cloned();
    }
    // Partial-apply 500 carries the ImportReport body; surface it to the caller
    // so the admin page can render it under an error-box rather than the
    // generic 5xx line.
    if r.status == 500 {
        if let Some(data) = r.body.get("data") {
            return Err(ApiError {
                status: 500,
                code: "PARTIAL_APPLY".to_string(),
                message: serde_json::to_string(data).unwrap_or_else(|_| r.body.to_string()),
                retry_after: None,
                request_id: r.request_id.clone(),
                bucket: None,
            });
        }
    }
    Err(super::error_from(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AC: a mocked 500 response shaped like the corrected api body (the
    /// report under `data`) decodes to `PARTIAL_APPLY`, not the generic
    /// `error_from` fallback.
    #[test]
    fn settings_archive_import_decodes_partial_apply_from_data_key() {
        let r = super::super::Resp {
            path: "/admin/settings-archive/import".to_string(),
            status: 500,
            body: json!({
                "success": false,
                "data": {
                    "plan": { "schema_version": 1, "singletons": [], "tables": [], "secrets": [], "secrets_provider": "database" },
                    "steps": [
                        { "step": "tier", "applied": true, "detail": null },
                        { "step": "branding", "applied": false, "detail": "transient failure" },
                    ],
                },
                "meta": { "request_id": "req-123" },
            }),
            set_cookies: vec![],
            retry_after_header: None,
            request_id: Some("req-123".to_string()),
        };

        let err = handle_settings_archive_import_response(&r).expect_err("500 must be an error");
        assert_eq!(err.status, 500);
        assert_eq!(err.code, "PARTIAL_APPLY");
        assert!(err.message.contains("branding"));
    }

    /// A 500 with no `data` key (the pre-fix api shape) still falls back to
    /// the generic `error_from` decoding, not a panic or a false PARTIAL_APPLY.
    #[test]
    fn settings_archive_import_falls_back_without_data_key() {
        let r = super::super::Resp {
            path: "/admin/settings-archive/import".to_string(),
            status: 500,
            body: json!({ "plan": {}, "steps": [] }),
            set_cookies: vec![],
            retry_after_header: None,
            request_id: Some("req-456".to_string()),
        };

        let err = handle_settings_archive_import_response(&r).expect_err("500 must be an error");
        assert_ne!(err.code, "PARTIAL_APPLY");
    }

    /// AC: with a healthy `/version` reply the System Status card decodes
    /// the version and revision. The endpoint answers with a bare JSON
    /// body, so `parse_bare` must drive the decode; `parse` looks up a
    /// non-existent `data` key and would surface the healthy API as
    /// "did not respond".
    #[test]
    fn api_version_decodes_a_bare_version_body() {
        let r = super::super::Resp {
            path: "/version".to_string(),
            status: 200,
            body: json!({
                "version": "0.22.1",
                "revision": "abcdef1234567890",
                "update": { "available": false, "latest_version": null },
            }),
            set_cookies: vec![],
            retry_after_header: None,
            request_id: None,
        };
        let v: ApiVersion = parse_bare(r).expect("healthy /version body decodes");
        assert_eq!(v.version, "0.22.1");
        assert_eq!(v.revision, "abcdef1234567890");
        assert!(v.update.is_some());
    }

    /// Regression guard: the old `parse(...)` call looked up `data`, which
    /// is never present on the bare `/version` body, and surfaced a healthy
    /// API as an error. Keep the asymmetry explicit in a test so a future
    /// change back to `parse` fails here.
    #[test]
    fn enveloped_parse_rejects_a_bare_version_body() {
        let r = super::super::Resp {
            path: "/version".to_string(),
            status: 200,
            body: json!({ "version": "0.22.1", "revision": "abcdef1234567890" }),
            set_cookies: vec![],
            retry_after_header: None,
            request_id: None,
        };
        let out: Result<ApiVersion, _> = parse(r);
        assert!(
            out.is_err(),
            "the enveloped decoder must still reject the bare /version body"
        );
    }
}
