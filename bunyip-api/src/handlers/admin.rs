//! Admin handlers
//!
//! This module contains HTTP handlers for admin management endpoints.

use actix_web::{web, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::sync::Arc;
use tokio;

use chrono::{Duration, Utc};

use super::{check_rate_limit, live_free_price_id};
use crate::config::{Config, TierConfig};
use crate::config_providers::{ConfigStack, DatabaseProvider};
use crate::errors::AppError;
use crate::middleware::{AdminUser, VerifiedAdminUser};
use crate::models::stripe::encrypt_secret;
use crate::models::{
    AuditAction, CreateApplication, CreateApplicationGroup, CreateAuditLog,
    CreatePasswordResetToken, CreateRefreshToken, DeleteApplicationRequest, MembershipStatus,
    MembershipTier, RateLimitConfig, ReorderApplicationsRequest, SetApplicationGroupRequest,
    StripeConfigResponse, StripePriceResponse, UpdateApplication, UpdateApplicationGroup,
    UserResponse,
};
use crate::repositories::{
    ApplicationGroupRepository, ApplicationRepository, AuditLogRepository, EmailConfigRepository,
    InviteRepository, MirzamConfigRepository, MokoshConfigRepository, NotificationRepository,
    StripeConfigRepository, TierConfigRepository, TokenRepository, TotpRepository, UserRepository,
};
use crate::responses::{created, get_request_id, paginated, success, success_no_data};
use crate::services::{
    argon2_offload, stripe_err, AppDownloadCache, AuthService, EmailService, EncryptionKeySet,
    JwtService, ReleaseCache, StripeService, TotpService, WebhookService,
};
use crate::validation;
use bunyip_domain::services::mirzam_sync::{AccountChange, MirzamSync};
use bunyip_domain::services::{BunyipEvent, EventBus};
use bunyip_oci::services::ManifestCache;

// SPEC-10.12.1: a refused startup-only value is a 400 naming the variable, never a silent fallback.
/// the declared provider stack for one admin-managed section, plus
/// the one-word source label the page shows.
///
/// A Group-1 startup value in a row is refused by the database provider and
/// surfaces here as an operator-facing 400 naming the key, never as a silent
/// fallback to another provider.
pub(crate) fn section_stack(
    database: Result<DatabaseProvider, crate::config::ConfigFailure>,
    keys: &[&str],
) -> Result<(ConfigStack, &'static str), AppError> {
    let database = database.map_err(|failure| {
        AppError::BadRequest(format!(
            "{} is not usable - {}. {}",
            failure.var, failure.reason, failure.remedy
        ))
    })?;
    let stack = ConfigStack::with_database(database);
    let source = stack
        .serving_any(keys)
        .map(|kind| kind.as_str())
        // No provider holds any of this section's keys, so the built-in
        // defaults stand, which is what the page has always called
        // "environment".
        .unwrap_or("environment");
    Ok((stack, source))
}

// SPEC-10.2.15: publish only after the revoke and the audit write.
/// publish a `claims_changed` event for the given user. Fire-and-
/// forget: the event bus drops the event silently when no tabs are subscribed.
/// Mutation handlers call this AFTER the revoke + audit write so a busy SPA
/// reacting to the SSE delivery never races a half-applied DB change.
fn announce_claims_changed(bus: &EventBus, user_id: uuid::Uuid) {
    bus.publish(BunyipEvent::ClaimsChanged { user_id });
}

// SPEC-10.2.15: next refresh fails so a new sign-in carries the changed claims.
/// revoke every refresh-token family belonging to `user_id` so the
/// next request from any of their tabs 401s on `/auth/refresh`, bounces to
/// `/login`, and the fresh sign-in mints tokens carrying the just-mutated
/// claims (role / membership / lifetime / status). Mirrors the pattern
/// already wired into [`update_user_role`].
///
/// Returns `Ok(true)` to signal "sessions revoked" so the audit log can carry
/// `sessions_revoked: true` metadata. `Ok(false)` is reserved for callers that
/// want to skip the revoke (a no-op mutation, an already-deactivated user,
/// etc.) and is currently never returned by this helper itself; gating "did
/// the mutation actually change something" stays in each handler.
async fn revoke_user_sessions(pool: &PgPool, user_id: uuid::Uuid) -> Result<bool, AppError> {
    TokenRepository::revoke_all_user_refresh_tokens(pool, user_id).await?;
    Ok(true)
}

// =============================================================================
// User Management
// =============================================================================

/// Query parameters for listing users
#[derive(Debug, Deserialize)]
pub struct ListUsersQuery {
    pub page: Option<i32>,
    pub per_page: Option<i32>,
    pub search: Option<String>,
    pub status: Option<String>,
    /// When `Some(false)`, list suspended (soft-deleted) accounts instead of
    /// live ones, so an admin can find and reactivate them.
    pub active: Option<bool>,
    /// filter by subscription tier (`early_adopter` / `standard` /
    /// `lifetime` / `free`). Blank / absent = all tiers.
    #[serde(default)]
    pub tier: Option<String>,
    /// filter by email-verified status. Absent = both.
    #[serde(default)]
    pub verified: Option<bool>,
    /// overhaul: whitelisted sort column - `email` / `tier` /
    /// `verified` / `joined`. Absent / unknown = newest-first by join date.
    #[serde(default)]
    pub sort: Option<String>,
    /// Sort direction: `asc` / `desc`. Absent = `desc` (newest first).
    #[serde(default)]
    pub dir: Option<String>,
}

// SPEC-10.2.1: filtered, sorted, paginated user list.
/// GET /v1/admin/users
/// List all users with pagination
pub async fn list_users(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    query: web::Query<ListUsersQuery>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);
    let status_filter = query
        .status
        .as_ref()
        .map(|s| MembershipStatus::from(s.as_str()));

    // tier / verified filters for the consolidated users list. Blank
    // tier is treated as "no filter" so `?tier=` from an "All" selection is a
    // no-op rather than matching nothing.
    let tier_filter = query
        .tier
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    // Default direction is descending (newest-first / Z-A), so an absent `dir`
    // preserves the historical newest-first ordering.
    let sort_desc = query.dir.as_deref() != Some("asc");
    let (users, total) = UserRepository::list_paginated(
        &pool,
        page,
        per_page,
        query.search.as_deref(),
        status_filter,
        query.active,
        tier_filter,
        query.verified,
        query.sort.as_deref(),
        sort_desc,
    )
    .await?;

    let user_responses: Vec<UserResponse> = users.into_iter().map(UserResponse::from).collect();

    Ok(paginated(user_responses, total, page, per_page, request_id))
}

// SPEC-10.2.2: single user or 404.
/// GET /v1/admin/users/{user_id}
/// Get a specific user
pub async fn get_user(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    let user = UserRepository::find_by_id(&pool, user_id)
        .await?
        .ok_or(AppError::not_found("User"))?;

    Ok(success(UserResponse::from(user), request_id))
}

/// Request body for activating/deactivating user
#[derive(Debug, Deserialize)]
pub struct UpdateUserStatusRequest {
    pub active: bool,
}

// SPEC-10.2.3, SPEC-10.2.4, SPEC-10.2.14: verified-admin activate or deactivate, sessions revoked.
/// PUT /v1/admin/users/{user_id}/status
/// Activate or deactivate a user
pub async fn update_user_status(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    oidc_provider: web::Data<Option<Arc<bunyip_oidc::services::oidc_provider::OidcProvider>>>,
    bus: web::Data<Arc<EventBus>>,
    mirzam: Option<web::Data<MirzamSync>>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<UpdateUserStatusRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    if body.active {
        // Reactivate: clear deleted_at. `restore` returns false when the user
        // is not a soft-deleted row (already active or unknown id) so we can
        // 404 instead of silently succeeding.
        let restored = UserRepository::restore(&pool, user_id).await?;
        if !restored {
            return Err(AppError::not_found("Deleted user"));
        }

        // deactivating removed the account from both Mirzam lists.
        // A reactivated account with a verified address rejoins them as on
        // verification: notices always (only bunyip ever removes anyone from
        // it), product updates only if the person had not left it themselves.
        // The sync reads the account and skips it when it is unverified.
        crate::mirzam_sync::notify(&mirzam, AccountChange::Verified { user_id });

        // revoke any lingering refresh-token families. A soft-
        // deleted user shouldn't have live tokens (auth middleware drops them
        // on `deleted_at IS NOT NULL`) but belt-and-braces so a stale token
        // from a future regression cannot leak past reactivation.
        let sessions_revoked = revoke_user_sessions(pool.get_ref(), user_id).await?;

        let audit_log = CreateAuditLog::new(AuditAction::AdminUserActivated)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("user", user_id)
            .with_metadata(serde_json::json!({
                "sessions_revoked": sessions_revoked,
            }));
        AuditLogRepository::create(&pool, audit_log).await?;

        // tell any open SPA tab the claims set is dirty.
        announce_claims_changed(bus.as_ref(), user_id);
    } else {
        let target_user = UserRepository::find_by_id(&pool, user_id)
            .await?
            .ok_or(AppError::not_found("User"))?;

        UserRepository::soft_delete(&pool, user_id).await?;

        // a deactivated account is a deleted one (the same soft
        // delete), so it leaves both Mirzam lists. Reactivating rejoins them
        // (see the branch above).
        crate::mirzam_sync::notify(
            &mirzam,
            AccountChange::Deleted {
                user_id,
                email: target_user.email.clone(),
                was_verified: target_user.email_verified,
            },
        );

        // a deactivation must take effect immediately. Without
        // this, an already-signed-in user keeps an admin-claim access token
        // until it expires (up to 15 min) and a refresh token usable for its
        // full TTL even though the row now has `deleted_at` set.
        let sessions_revoked = revoke_user_sessions(pool.get_ref(), user_id).await?;

        let audit_log = CreateAuditLog::new(AuditAction::AdminUserDeactivated)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("user", user_id)
            .with_metadata(serde_json::json!({
                "target_email": target_user.email,
                "sessions_revoked": sessions_revoked,
            }));
        AuditLogRepository::create(&pool, audit_log).await?;

        if let Some(provider) = oidc_provider.as_ref().as_ref().cloned() {
            tokio::spawn(dispatch_lifecycle_event(provider, user_id, "user.deleted"));
        }

        // also publish a session_revoked event so any tabs the
        // user has open redirect to /login immediately. claims_changed alone
        // would also catch them on next refresh but session_revoked is the
        // proactive surface 's design uses for explicit revoke.
        bus.publish(BunyipEvent::SessionRevoked {
            user_id,
            reason: "admin_deactivate",
        });
    }

    Ok(success_no_data(request_id))
}

// SPEC-10.2.5, SPEC-10.2.14: soft delete with self and admin guards.
/// DELETE /v1/admin/users/{user_id}
/// Delete a user (soft delete)
pub async fn delete_user(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    oidc_provider: web::Data<Option<Arc<bunyip_oidc::services::oidc_provider::OidcProvider>>>,
    mirzam: Option<web::Data<MirzamSync>>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    // Prevent self-deletion
    if admin.0.sub == user_id {
        return Err(AppError::validation(
            "user_id",
            "Cannot delete your own account",
        ));
    }

    // Check if user exists
    let target_user = UserRepository::find_by_id(&pool, user_id)
        .await?
        .ok_or_else(|| AppError::not_found("User"))?;

    // Prevent deleting other admins (optional safety measure)
    if target_user.role == "admin" {
        return Err(AppError::validation("user_id", "Cannot delete admin users"));
    }

    UserRepository::soft_delete(&pool, user_id).await?;

    // revoke every refresh-token family for the deleted user so
    // existing sessions cannot keep minting access tokens against the
    // now-tombstoned row. Matches the sibling `update_user_status` deactivation
    // path (line 415), which already does this.
    TokenRepository::revoke_all_user_refresh_tokens(pool.get_ref(), user_id).await?;

    // leave Mirzam's two lists, with the address read above.
    crate::mirzam_sync::notify(
        &mirzam,
        AccountChange::Deleted {
            user_id,
            email: target_user.email.clone(),
            was_verified: target_user.email_verified,
        },
    );

    tracing::info!(
        admin_id = %admin.0.sub,
        deleted_user_id = %user_id,
        deleted_user_email = %target_user.email,
        "Admin deleted user"
    );

    let audit_log = CreateAuditLog::new(AuditAction::AdminUserDeleted)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("user", user_id)
        .with_metadata(serde_json::json!({
            "target_email": target_user.email,
            "target_role": target_user.role,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    if let Some(provider) = oidc_provider.as_ref().as_ref().cloned() {
        tokio::spawn(dispatch_lifecycle_event(provider, user_id, "user.deleted"));
    }

    Ok(success_no_data(request_id))
}

/// Request body for updating user role
#[derive(Debug, Deserialize)]
pub struct UpdateUserRoleRequest {
    pub role: String,
}

// SPEC-10.2.6, SPEC-10.2.7, SPEC-10.2.14: role change revokes sessions when it changes.
/// PUT /v1/admin/users/{user_id}/role
/// Change a user's role
pub async fn update_user_role(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    bus: web::Data<Arc<EventBus>>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<UpdateUserRoleRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    // Validate role
    let valid_roles = ["subscriber", "admin"];
    if !valid_roles.contains(&body.role.as_str()) {
        return Err(AppError::validation(
            "role",
            "Invalid role. Must be 'subscriber' or 'admin'",
        ));
    }

    // Prevent changing own role
    if admin.0.sub == user_id {
        return Err(AppError::validation(
            "user_id",
            "Cannot change your own role",
        ));
    }

    let target_user = UserRepository::find_by_id(&pool, user_id)
        .await?
        .ok_or(AppError::not_found("User"))?;
    let old_role = target_user.role.clone();

    let updated_user = UserRepository::update_role(&pool, user_id, &body.role).await?;

    // Revoke the target user's existing sessions when the role actually changes
    // . A privilege change must take effect immediately: otherwise a
    // demoted admin keeps an admin-claim access token until it expires (up to
    // 15 min) and an admin-capable refresh token for up to its full lifetime.
    // Revoking forces a re-login that mints tokens carrying the new role claim.
    let role_changed = old_role != body.role;
    if role_changed {
        TokenRepository::revoke_all_user_refresh_tokens(pool.get_ref(), user_id).await?;
        // send a session_revoked event so the user's open tabs
        // redirect to /login at once (claims_changed would also work but
        // session_revoked carries the explicit reason the SPA can flash).
        bus.publish(BunyipEvent::SessionRevoked {
            user_id,
            reason: "role_change",
        });
    }

    tracing::info!(
        admin_id = %admin.0.sub,
        target_user_id = %user_id,
        new_role = %body.role,
        sessions_revoked = role_changed,
        "Admin changed user role"
    );

    let audit_log = CreateAuditLog::new(AuditAction::AdminUserRoleChanged)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("user", user_id)
        .with_old_values(serde_json::json!({ "role": old_role }))
        .with_new_values(serde_json::json!({ "role": &body.role }))
        .with_metadata(serde_json::json!({
            "target_email": target_user.email,
            "sessions_revoked": role_changed,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(success(UserResponse::from(updated_user), request_id))
}

/// Request body for admin email correction.
#[derive(Debug, Deserialize)]
pub struct UpdateUserEmailRequest {
    pub email: String,
    /// When true the corrected address is stored already-verified; when
    /// false (the default) the user keeps an unverified address until they
    /// complete the verification flow.
    #[serde(default)]
    pub verified: bool,
}

// SPEC-10.2.8, SPEC-10.2.9, SPEC-10.2.14: soft-deleted addresses stay reserved.
/// PUT /v1/admin/users/{user_id}/email
/// Correct a user's email address. Admin-only override of the
/// normal user-initiated, email-confirmed change flow: the new address is
/// written directly, optionally marked verified in the same edit.
pub async fn update_user_email(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    mirzam: Option<web::Data<MirzamSync>>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<UpdateUserEmailRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    // Normalize like the rest of the auth surface (lower-cased, trimmed).
    let new_email = body.email.trim().to_lowercase();
    crate::validation::validate_email(&new_email)?;

    let target_user = UserRepository::find_by_id(&pool, user_id)
        .await?
        .ok_or(AppError::not_found("User"))?;
    let old_email = target_user.email.clone();

    // No-op edits that only flip verification are still allowed, but a real
    // address change must not collide with another live OR soft-deleted
    // account (: soft-deleted emails are permanently reserved, so
    // even an admin cannot rename a user's email onto a reserved identity).
    if new_email != old_email.to_lowercase()
        && UserRepository::email_reserved(pool.get_ref(), &new_email).await?
    {
        return Err(AppError::conflict("Email already registered"));
    }

    UserRepository::update_email(pool.get_ref(), user_id, &new_email, body.verified).await?;

    // move, add or remove the address on Mirzam's lists according
    // to the verified state either side of the edit.
    crate::mirzam_sync::notify(
        &mirzam,
        AccountChange::EmailChanged {
            user_id,
            old_email: old_email.clone(),
            was_verified: target_user.email_verified,
            new_email: new_email.clone(),
            now_verified: body.verified,
        },
    );

    tracing::info!(
        admin_id = %admin.0.sub,
        target_user_id = %user_id,
        verified = body.verified,
        "Admin changed user email"
    );

    let audit_log = CreateAuditLog::new(AuditAction::AdminUserEmailChanged)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("user", user_id)
        .with_old_values(serde_json::json!({ "email": old_email }))
        .with_new_values(
            serde_json::json!({ "email": new_email, "email_verified": body.verified }),
        );
    AuditLogRepository::create(&pool, audit_log).await?;

    let updated_user = UserRepository::find_by_id(&pool, user_id)
        .await?
        .ok_or(AppError::not_found("User"))?;

    Ok(success(UserResponse::from(updated_user), request_id))
}

// SPEC-10.2.10, SPEC-10.2.14: force-verify, audited even when already verified.
/// POST /v1/admin/users/{user_id}/email/verify
/// Force-verify a user's email address without the user completing the
/// email-verification flow.
pub async fn verify_user_email(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    mirzam: Option<web::Data<MirzamSync>>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    let target_user = UserRepository::find_by_id(&pool, user_id)
        .await?
        .ok_or(AppError::not_found("User"))?;

    if UserRepository::set_email_verified(&pool, user_id).await? {
        // newly verified, so the account joins Mirzam's lists.
        crate::mirzam_sync::notify(&mirzam, AccountChange::Verified { user_id });
    }

    tracing::info!(
        admin_id = %admin.0.sub,
        target_user_id = %user_id,
        "Admin force-verified user email"
    );

    let audit_log = CreateAuditLog::new(AuditAction::AdminUserEmailVerified)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("user", user_id)
        .with_metadata(serde_json::json!({
            "target_email": target_user.email,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(success_no_data(request_id))
}

// SPEC-10.2.11, SPEC-10.2.14: secret deleted before the flag is cleared.
/// POST /v1/admin/users/{user_id}/two-factor/reset
/// Clear a user's two-factor authentication: delete their TOTP
/// secret + recovery codes and flip `two_factor_enabled` off so a locked-out
/// user can re-enrol from scratch.
pub async fn reset_user_two_factor(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    let target_user = UserRepository::find_by_id(&pool, user_id)
        .await?
        .ok_or(AppError::not_found("User"))?;

    // Drop the TOTP secret + recovery codes first, then clear the flag. Either
    // order leaves a consistent "2FA off" state; doing the delete first means a
    // mid-way failure never leaves the flag off while a stale secret lingers.
    TotpRepository::delete_by_user_id(&pool, user_id).await?;
    UserRepository::set_two_factor_enabled(&pool, user_id, false).await?;

    tracing::info!(
        admin_id = %admin.0.sub,
        target_user_id = %user_id,
        "Admin reset user two-factor authentication"
    );

    let audit_log = CreateAuditLog::new(AuditAction::AdminUserTwoFactorReset)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("user", user_id)
        .with_metadata(serde_json::json!({
            "target_email": target_user.email,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(success_no_data(request_id))
}

// =============================================================================
// Membership Management
// =============================================================================

/// Request body for granting membership
#[derive(Debug, Deserialize)]
pub struct GrantMembershipRequest {
    pub user_id: uuid::Uuid,
    pub price_locked: Option<bool>,
    pub locked_price_amount: Option<i32>,
}

// SPEC-10.3.1, SPEC-10.3.2, SPEC-10.3.3, SPEC-10.3.4: free grant with optional price lock.
/// POST /v1/admin/memberships/grant
/// Grant a free membership to a user (permanent access, no payment required).
/// Creates a $0 Stripe subscription so the user receives invoices.
pub async fn grant_membership(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
    tier_config: web::Data<Arc<std::sync::RwLock<TierConfig>>>,
    bus: web::Data<Arc<EventBus>>,
    body: web::Json<GrantMembershipRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // Grant free tier - sets lifetime_member=true and membership_status='active'
    let user =
        UserRepository::grant_free_membership(pool.get_ref(), body.user_id, admin.0.sub).await?;

    // Create $0 Stripe subscription for invoice generation (: the
    // price id comes from the live tier config, not from env).
    if let Some(free_price_id) = live_free_price_id(&tier_config) {
        let customer_id = match user.stripe_customer_id {
            Some(id) => id,
            None => {
                let id = stripe
                    .create_customer(&user.email, user.id)
                    .await
                    .map_err(stripe_err)?;
                UserRepository::update_stripe_customer_id(pool.get_ref(), user.id, &id).await?;
                id
            }
        };
        stripe
            .create_free_subscription(&customer_id, &free_price_id)
            .await
            .map_err(stripe_err)?;
    }

    // Lock price at $0 if requested
    let price_locked = body.price_locked.unwrap_or(false);
    let locked_amount = body.locked_price_amount.unwrap_or(0);
    if price_locked {
        UserRepository::lock_price(
            pool.get_ref(),
            body.user_id,
            "price_admin_grant",
            locked_amount,
        )
        .await?;
    }

    // `grant_free_membership` sets `lifetime_member=true` and
    // `membership_status=active`. Both are inputs to `has_member_access`
    // (the dashboard's per-app gate), so existing tokens minted before the
    // grant carry stale claims. Force re-login so the next request mints
    // fresh tokens with the new state.
    let sessions_revoked = revoke_user_sessions(pool.get_ref(), body.user_id).await?;
    // notify any open SPA tab so it refreshes in place.
    announce_claims_changed(bus.as_ref(), body.user_id);

    let audit_log = CreateAuditLog::new(AuditAction::AdminMembershipGranted)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("user", body.user_id)
        .with_metadata(serde_json::json!({
            "tier": "free",
            "price_locked": price_locked,
            "locked_price_amount": locked_amount,
            "sessions_revoked": sessions_revoked,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(success_no_data(request_id))
}

// SPEC-10.3.5: 404 before any change; sessions revoked.
/// POST /v1/admin/memberships/revoke
/// Revoke a membership from a user
pub async fn revoke_membership(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    bus: web::Data<Arc<EventBus>>,
    body: web::Json<GrantMembershipRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // fail fast on a nonexistent user instead of running three
    // bare UPDATEs that update zero rows, then writing an audit log that
    // claims the operation succeeded. Mirrors `grant_membership`'s pattern.
    UserRepository::find_by_id(pool.get_ref(), body.user_id)
        .await?
        .ok_or_else(|| AppError::not_found("User"))?;

    UserRepository::update_membership_status(
        pool.get_ref(),
        body.user_id,
        MembershipStatus::Canceled,
    )
    .await?;

    // Reset tier to standard so the slot opens back up for the next user
    UserRepository::reset_membership_tier(pool.get_ref(), body.user_id).await?;

    // Clear any grace period
    UserRepository::clear_grace_period(pool.get_ref(), body.user_id).await?;

    // a revoke is a privilege-DOWNGRADE so the security argument
    // is the strongest of any handler in this set. Without this, the user
    // keeps an admin-or-active-member claim for the full refresh-token TTL
    // (30 days for subscribers) after their membership was canceled.
    let sessions_revoked = revoke_user_sessions(pool.get_ref(), body.user_id).await?;
    // revoked membership is a privilege-downgrade visible to the
    // user immediately as "Membership Required" banners. Push the event so
    // the open tab does not keep flashing the active-member UI.
    announce_claims_changed(bus.as_ref(), body.user_id);

    let audit_log = CreateAuditLog::new(AuditAction::AdminMembershipRevoked)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("user", body.user_id)
        .with_metadata(serde_json::json!({
            "sessions_revoked": sessions_revoked,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(success_no_data(request_id))
}

/// Query parameters for listing memberships
#[derive(Debug, Deserialize)]
pub struct ListMembershipsQuery {
    pub page: Option<i32>,
    pub per_page: Option<i32>,
    pub status: Option<String>,
    /// AC4: filter by subscription tier (`early_adopter` /
    /// `standard` / `lifetime` / `free`) for the members-by-tier admin view.
    /// Takes precedence over `status`.
    pub tier: Option<String>,
}

// SPEC-10.3.6: tier view lists oldest first so early-adopter slots read in claim order.
/// SQL backing the members-by-tier filter. Ordered by `created_at`
/// ASC so early-adopter slot holders list in the deterministic order they
/// claimed their slots (earliest first = slot 1..N), making occupancy
/// referenceable. Held as a const so the ordering/predicate is unit-testable
/// without a live database.
const MEMBERS_BY_TIER_SQL: &str = r#"
            SELECT id AS user_id, email AS user_email, stripe_customer_id,
                   membership_status AS status,
                   COALESCE(membership_tier, 'standard') AS membership_tier,
                   membership_override_by,
                   created_at
            FROM users
            WHERE COALESCE(membership_tier, 'standard') = $3 AND deleted_at IS NULL
            ORDER BY created_at ASC
            LIMIT $1 OFFSET $2
            "#;

// SPEC-10.3.6: tier takes precedence over status; saturating offset.
/// GET /v1/admin/memberships
/// List all memberships with pagination (sourced from users table)
pub async fn list_memberships(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    query: web::Query<ListMembershipsQuery>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);
    // compute the offset in i64 and saturate, mirroring
    // , so a page value large enough to overflow an i32
    // multiply cannot panic (debug) or wrap to a negative OFFSET (release).
    let offset = (page as i64 - 1).saturating_mul(per_page as i64).max(0);

    let (memberships, total) = if let Some(ref tier) = query.tier {
        // AC4: members-by-tier view. All (non-deleted) holders of
        // the tier, oldest first so early-adopter slots read in claim order.
        let rows = sqlx::query_as::<_, crate::models::AdminMembershipResponse>(MEMBERS_BY_TIER_SQL)
            .bind(per_page)
            .bind(offset)
            .bind(tier)
            .fetch_all(pool.get_ref())
            .await?;

        let total: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM users WHERE COALESCE(membership_tier, 'standard') = $1 AND deleted_at IS NULL",
        )
        .bind(tier)
        .fetch_one(pool.get_ref())
        .await?;

        (rows, total.0)
    } else if let Some(ref status) = query.status {
        let rows = sqlx::query_as::<_, crate::models::AdminMembershipResponse>(
            r#"
            SELECT id AS user_id, email AS user_email, stripe_customer_id,
                   membership_status AS status,
                   COALESCE(membership_tier, 'standard') AS membership_tier,
                   membership_override_by,
                   created_at
            FROM users
            WHERE membership_status = $3 AND deleted_at IS NULL
            ORDER BY created_at DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(per_page)
        .bind(offset)
        .bind(status)
        .fetch_all(pool.get_ref())
        .await?;

        let total: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM users WHERE membership_status = $1 AND deleted_at IS NULL",
        )
        .bind(status)
        .fetch_one(pool.get_ref())
        .await?;

        (rows, total.0)
    } else {
        let rows = sqlx::query_as::<_, crate::models::AdminMembershipResponse>(
            r#"
            SELECT id AS user_id, email AS user_email, stripe_customer_id,
                   membership_status AS status,
                   COALESCE(membership_tier, 'standard') AS membership_tier,
                   membership_override_by,
                   created_at
            FROM users
            WHERE membership_status != 'none' AND deleted_at IS NULL
            ORDER BY created_at DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(per_page)
        .bind(offset)
        .fetch_all(pool.get_ref())
        .await?;

        let total: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM users WHERE membership_status != 'none' AND deleted_at IS NULL",
        )
        .fetch_one(pool.get_ref())
        .await?;

        (rows, total.0)
    };

    Ok(paginated(memberships, total, page, per_page, request_id))
}

// =============================================================================
// Application Management
// =============================================================================

// SPEC-10.5.1: includes inactive applications.
/// GET /v1/admin/applications
/// List all applications (including inactive). decorates each row
/// with its most-recent `application_url_checks` outcome so the admin list can
/// render the "Last check" column in one request.
pub async fn list_all_applications(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    let apps = ApplicationRepository::list_all(&pool).await?;
    let ids: Vec<uuid::Uuid> = apps.iter().map(|a| a.id).collect();
    let latest =
        crate::repositories::ApplicationUrlCheckRepository::latest_per_application(&pool, &ids)
            .await?;
    let decorated: Vec<serde_json::Value> = apps
        .into_iter()
        .map(|a| {
            let last = latest.iter().find(|c| c.application_id == a.id);
            let mut v = serde_json::to_value(&a).unwrap_or(serde_json::Value::Null);
            if let serde_json::Value::Object(ref mut m) = v {
                m.insert(
                    "last_check_status".into(),
                    serde_json::json!(last.map(|c| c.status.clone())),
                );
                m.insert(
                    "last_check_at".into(),
                    serde_json::json!(last.map(|c| c.checked_at)),
                );
                m.insert(
                    "last_check_error_detail".into(),
                    serde_json::json!(last.and_then(|c| c.error_detail.clone())),
                );
            }
            v
        })
        .collect();

    Ok(success(
        serde_json::json!({ "applications": decorated }),
        request_id,
    ))
}

// SPEC-10.5.2: sort order is the index in the list.
/// PUT /v1/admin/applications/reorder
/// Set the display order of all applications from an explicit id list
/// . Replaces the pairwise swap: each id's `sort_order` becomes its
/// index in the list, so positions stay distinct and reordering cannot no-op.
pub async fn reorder_applications(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    body: web::Json<ReorderApplicationsRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    ApplicationRepository::set_order(&pool, &body.ordered_ids).await?;

    let apps = ApplicationRepository::list_all(&pool).await?;

    Ok(success(
        serde_json::json!({ "applications": apps }),
        request_id,
    ))
}

// SPEC-10.5.3, SPEC-10.5.4, SPEC-10.5.5, SPEC-10.5.6, SPEC-10.5.7: merged validation, caches, webhooks, audit.
/// PUT /v1/admin/applications/{app_id}
/// Update an application
pub async fn update_application(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<UpdateApplication>,
    webhook_service: web::Data<Arc<WebhookService>>,
    release_cache: web::Data<Option<Arc<ReleaseCache>>>,
    download_cache: web::Data<Option<Arc<AppDownloadCache>>>,
    manifest_cache: web::Data<Option<Arc<ManifestCache>>>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let app_id = path.into_inner();

    let old_app = ApplicationRepository::find_by_id(&pool, app_id)
        .await?
        .ok_or(AppError::not_found("Application"))?;

    // Validate the MERGED distribution config (body values overlaid on the
    // existing row) using the shared model rules, so a bad value is a clean
    // 400 instead of a DB CHECK-constraint 500 and create/update cannot drift.
    if let Err((field, message)) = body.distribution_merged(&old_app).validate() {
        return Err(AppError::validation(field, &message));
    }

    // Capture the old artifact source before update for cache invalidation
    let old_source = old_app.download_source();
    let old_pinned_image_tag = old_app.pinned_image_tag.clone();

    let app = ApplicationRepository::update(&pool, app_id, &body).await?;

    // retain the current pin(s) in the version history so a later bump adds a
    // version rather than losing this one. Covers both distribution paths - the OCI image
    // tag and the binary release/package tag - so binaries are retained the same way
    // images are; an app sets one of the two. Idempotent; best-effort so a history-write
    // hiccup never fails the update.
    for tag in [
        app.pinned_image_tag.as_deref(),
        app.pinned_release_tag.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Err(e) = ApplicationRepository::record_version(&pool, app.id, tag, None).await {
            tracing::warn!(error = %e, app_id = %app.id, tag, "application_versions record failed");
        }
    }

    // Invalidate caches if the download source (owner/repo/package/tag) changed
    if let Some(old_source) = old_source {
        if app.download_source().as_ref() != Some(&old_source) {
            if let Some(rc) = release_cache.get_ref().as_ref() {
                rc.invalidate(app.id, &old_source).await;
            }
            if let Some(dc) = download_cache.get_ref().as_ref() {
                if let Err(e) = dc
                    .invalidate_app_version(app.id, old_source.version())
                    .await
                {
                    tracing::warn!(error = %e, "download cache invalidation failed");
                }
            }
        }
    }

    // Invalidate OCI manifest cache if the pinned image tag changed.
    // On-disk blob eviction is handled by BlobCache's async LRU.
    if old_pinned_image_tag != app.pinned_image_tag {
        if let Some(mc) = manifest_cache.get_ref().as_ref() {
            mc.invalidate_app(app.id).await;
        }
    }

    // Notify child app if maintenance mode or active status changed
    let maintenance_changed = old_app.maintenance_mode != app.maintenance_mode;
    let active_changed = old_app.is_active != app.is_active;
    if maintenance_changed || active_changed {
        let ws = webhook_service.into_inner();
        let app_clone = app.clone();
        actix_web::rt::spawn(async move {
            if maintenance_changed {
                ws.notify_maintenance_change(&app_clone).await;
            }
            if active_changed {
                ws.notify_active_change(&app_clone).await;
            }
        });
    }

    // Audit log for all application updates
    let audit_log = CreateAuditLog::new(AuditAction::ApplicationUpdated)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("application", app_id)
        .with_old_values(serde_json::json!({
            "name": old_app.name,
            "is_active": old_app.is_active,
            "maintenance_mode": old_app.maintenance_mode,
        }))
        .with_new_values(serde_json::json!({
            "name": app.name,
            "is_active": app.is_active,
            "maintenance_mode": app.maintenance_mode,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    // Additional specific log when maintenance mode changes
    if maintenance_changed {
        let maintenance_log = CreateAuditLog::new(AuditAction::ApplicationMaintenanceToggled)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("application", app_id)
            .with_metadata(serde_json::json!({
                "application_name": app.name,
                "maintenance_mode": app.maintenance_mode,
            }));
        AuditLogRepository::create(&pool, maintenance_log).await?;
    }

    Ok(success(app, request_id))
}

/// Body for [`replay_account_delete`]: which app to re-notify.
#[derive(Debug, Deserialize)]
pub struct ReplayAccountDeleteRequest {
    /// Slug of the connected app whose `account_deleted` webhook to re-fire.
    pub app_slug: String,
}

// SPEC-10.5.8, SPEC-10.5.9: a failed replay is an error, with the failure row recorded.
/// POST /v1/admin/account-deletes/{user_id}/replay
/// re-fire the `account_deleted` webhook to a single app for a user
/// whose original delete dispatch failed (its row sits in
/// `account_delete_dispatch_failures`). Admin-gated. Lets ops resolve a stuck
/// downstream purge without re-deleting the user. The outcome is recorded the
/// same way the delete fan-out records it (audit row, and a fresh failure row
/// if this attempt also exhausts), so the replay is itself observable.
pub async fn replay_account_delete(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    webhook_service: web::Data<Arc<WebhookService>>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<ReplayAccountDeleteRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    let app = ApplicationRepository::find_by_slug(&pool, &body.app_slug)
        .await?
        .ok_or(AppError::not_found("Application"))?;

    let outcome = webhook_service
        .dispatch_account_deleted(&app, user_id)
        .await;
    crate::handlers::user::record_account_delete_dispatch(&pool, user_id, &app, &outcome).await;

    tracing::info!(
        admin_id = %admin.0.sub,
        user_id = %user_id,
        app_slug = %app.slug,
        delivered = outcome.is_ok(),
        "admin replayed account_deleted webhook"
    );

    match outcome {
        Ok(()) => Ok(success(
            serde_json::json!({
                "user_id": user_id,
                "app_slug": app.slug,
                "status": "delivered",
            }),
            request_id,
        )),
        // Surface the failure to the admin (the failure row is already
        // persisted by record_account_delete_dispatch for a later retry).
        Err(err) => Err(AppError::internal(format!(
            "account_deleted webhook to {} still failing: {err}",
            app.slug
        ))),
    }
}

// SPEC-10.5.10, SPEC-10.5.11: validation order is part of the contract.
/// POST /v1/admin/applications
/// Create a new application
pub async fn create_application(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    body: web::Json<CreateApplication>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // Validate required fields
    if body.name.trim().is_empty() {
        return Err(AppError::validation("name", "Name is required"));
    }
    if body.slug.trim().is_empty() {
        return Err(AppError::validation("slug", "Slug is required"));
    }
    if body.display_name.trim().is_empty() {
        return Err(AppError::validation(
            "display_name",
            "Display name is required",
        ));
    }
    if body.container_name.trim().is_empty() {
        return Err(AppError::validation(
            "container_name",
            "Container name is required",
        ));
    }

    // Validate slug format
    validation::validate_slug(&body.slug).map_err(|_| {
        AppError::validation(
            "slug",
            "Slug must contain only lowercase letters, numbers, and hyphens",
        )
    })?;

    // Check slug uniqueness
    if ApplicationRepository::find_by_slug(&pool, &body.slug)
        .await?
        .is_some()
    {
        return Err(AppError::conflict(
            "An application with this slug already exists",
        ));
    }

    // Validate the distribution config (Forgejo downloads + OCI image) with
    // the shared model rules, so a product can be fully created in one call.
    if let Err((field, message)) = body.distribution().validate() {
        return Err(AppError::validation(field, &message));
    }

    let app = ApplicationRepository::create(&pool, &body).await?;

    // Audit log
    let audit_log = CreateAuditLog::new(AuditAction::ApplicationCreated)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("application", app.id)
        .with_metadata(serde_json::json!({
            "application_name": app.name,
            "application_slug": app.slug,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(created(app, request_id))
}

// SPEC-10.5.12, SPEC-10.5.13: password then TOTP before any lookup or delete.
/// DELETE /v1/admin/applications/{app_id}
/// Delete an application (requires password + 2FA)
pub async fn delete_application(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<DeleteApplicationRequest>,
    totp_service: web::Data<Arc<TotpService>>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let app_id = path.into_inner();

    // Look up the acting admin to get their password hash: the row this request
    // already read, else a query.
    let admin_user = crate::handlers::user::self_user(&req, &pool, admin.0.sub).await?;

    // Verify password
    let password_hash = admin_user
        .password_hash
        .clone()
        .ok_or_else(|| AppError::validation("password", "Account has no password set"))?;
    if !argon2_offload::verify_password(body.password.clone(), password_hash).await? {
        return Err(AppError::validation("password", "Invalid password"));
    }

    // Verify TOTP code (2FA must be enabled).
    //
    // `.map_err(|_|)` discarded the cause and reported every
    // error as "2FA must be enabled" - a DB failure looked indistinguishable
    // from a missing enrolment. Log the real cause at warn and still return
    // the validation error, so an admin sees a sensible message while the
    // operator sees why in the logs.
    let totp_valid = totp_service
        .verify_code(admin.0.sub, &body.totp_code)
        .await
        .map_err(|e| {
            tracing::warn!(
                user_id = %admin.0.sub,
                error = %e,
                "delete application: totp verify_code failed"
            );
            AppError::validation("totp_code", "2FA must be enabled to delete applications")
        })?;
    if !totp_valid {
        return Err(AppError::validation("totp_code", "Invalid 2FA code"));
    }

    // Find the application (for audit metadata)
    let app = ApplicationRepository::find_by_id(&pool, app_id)
        .await?
        .ok_or(AppError::not_found("Application"))?;

    // Delete
    ApplicationRepository::delete(&pool, app_id).await?;

    // Audit log
    let audit_log = CreateAuditLog::new(AuditAction::ApplicationDeleted)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_resource("application", app_id)
        .with_metadata(serde_json::json!({
            "application_name": app.name,
            "application_slug": app.slug,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(success_no_data(request_id))
}

// =============================================================================
// Application Groups
// =============================================================================

// SPEC-10.5.14: group list.
/// GET /v1/admin/application-groups
/// List all application groups.
pub async fn list_all_application_groups(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let groups = ApplicationGroupRepository::list(&pool).await?;
    Ok(success(serde_json::json!({ "groups": groups }), request_id))
}

// SPEC-10.5.15: group create.
/// POST /v1/admin/application-groups
/// Create an application group.
pub async fn create_application_group(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    body: web::Json<CreateApplicationGroup>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    if body.name.trim().is_empty() {
        return Err(AppError::validation("name", "Name is required"));
    }
    if body.display_name.trim().is_empty() {
        return Err(AppError::validation(
            "display_name",
            "Display name is required",
        ));
    }
    validation::validate_slug(&body.slug).map_err(|_| {
        AppError::validation(
            "slug",
            "Slug must contain only lowercase letters, numbers, and hyphens",
        )
    })?;
    if ApplicationGroupRepository::find_by_slug(&pool, &body.slug)
        .await?
        .is_some()
    {
        return Err(AppError::conflict(
            "An application group with this slug already exists",
        ));
    }

    let group = ApplicationGroupRepository::create(&pool, &body).await?;
    Ok(created(group, request_id))
}

// SPEC-10.5.16: group update; own slug is not a collision.
/// PUT /v1/admin/application-groups/{group_id}
/// Update an application group.
pub async fn update_application_group(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<UpdateApplicationGroup>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let group_id = path.into_inner();

    ApplicationGroupRepository::find_by_id(&pool, group_id)
        .await?
        .ok_or(AppError::not_found("Application group"))?;

    if let Some(slug) = body.slug.as_deref() {
        validation::validate_slug(slug).map_err(|_| {
            AppError::validation(
                "slug",
                "Slug must contain only lowercase letters, numbers, and hyphens",
            )
        })?;
        // A slug change must not collide with a different group.
        if let Some(existing) = ApplicationGroupRepository::find_by_slug(&pool, slug).await? {
            if existing.id != group_id {
                return Err(AppError::conflict(
                    "An application group with this slug already exists",
                ));
            }
        }
    }

    let group = ApplicationGroupRepository::update(&pool, group_id, &body).await?;
    Ok(success(group, request_id))
}

// SPEC-10.5.17: members are ungrouped by the foreign key.
/// DELETE /v1/admin/application-groups/{group_id}
/// Delete an application group. Members are ungrouped (FK ON DELETE SET NULL).
pub async fn delete_application_group(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let group_id = path.into_inner();

    ApplicationGroupRepository::find_by_id(&pool, group_id)
        .await?
        .ok_or(AppError::not_found("Application group"))?;

    ApplicationGroupRepository::delete(&pool, group_id).await?;
    Ok(success_no_data(request_id))
}

// SPEC-10.5.18: assign or clear an application's group.
/// PUT /v1/admin/applications/{app_id}/group
/// Assign an application to a group, or clear it (`group_id = null`).
pub async fn set_application_group(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<SetApplicationGroupRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let app_id = path.into_inner();

    ApplicationRepository::find_by_id(&pool, app_id)
        .await?
        .ok_or(AppError::not_found("Application"))?;

    if let Some(group_id) = body.group_id {
        ApplicationGroupRepository::find_by_id(&pool, group_id)
            .await?
            .ok_or(AppError::not_found("Application group"))?;
    }

    ApplicationRepository::set_group(&pool, app_id, body.group_id).await?;
    Ok(success_no_data(request_id))
}

// =============================================================================
// Audit Logs
// =============================================================================

/// Query parameters for listing audit logs
#[derive(Debug, Deserialize)]
pub struct ListAuditLogsQuery {
    pub page: Option<i32>,
    pub per_page: Option<i32>,
    pub user_id: Option<uuid::Uuid>,
    pub action: Option<String>,
    pub admin_only: Option<bool>,
    /// optional severity filter (`info`, `warning`, `error`,
    /// `critical`). Rejected with 400 if it does not round-trip through
    /// `AuditSeverity::parse`.
    pub severity: Option<String>,
    /// optional time window. Accepts an ISO 8601 timestamp OR a
    /// short vocabulary (`1h`, `24h`, `7d`, `30d`). Resolves to a
    /// `created_at >=` lower bound.
    pub since: Option<String>,
    /// free-text search over `actor_email` and
    /// `resource_id::text`. 128-char cap; longer is a 400.
    pub q: Option<String>,
}

// SPEC-10.7.3: RFC 3339 or a short relative window, else a 400 on `since`.
/// Resolve the `since` query parameter into a UTC lower bound.
/// Accepts an ISO 8601 timestamp OR one of the short forms (`1h`, `24h`,
/// `7d`, `30d`). Anything else is a 400.
fn resolve_since(raw: &str) -> Result<chrono::DateTime<chrono::Utc>, AppError> {
    let raw = raw.trim();
    if let Ok(ts) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Ok(ts.with_timezone(&chrono::Utc));
    }
    let now = chrono::Utc::now();
    match raw {
        "1h" => Ok(now - chrono::Duration::hours(1)),
        "24h" => Ok(now - chrono::Duration::hours(24)),
        "7d" => Ok(now - chrono::Duration::days(7)),
        "30d" => Ok(now - chrono::Duration::days(30)),
        _ => Err(AppError::validation(
            "since",
            "must be an RFC3339 timestamp or one of: 1h, 24h, 7d, 30d",
        )),
    }
}

// SPEC-10.7.1, SPEC-10.7.2, SPEC-10.7.3, SPEC-10.7.4: filters are validated before the query.
/// GET /v1/admin/audit-logs
/// List audit logs with pagination
pub async fn list_audit_logs(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    query: web::Query<ListAuditLogsQuery>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(50).clamp(1, 100);

    // severity is validated against the enum before touching
    // the repository, so a stored row with an unknown value never masks a
    // bad request.
    let severity = query
        .severity
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| {
            crate::models::AuditSeverity::parse(v).ok_or_else(|| {
                AppError::validation("severity", "must be one of: info, warning, error, critical")
            })
        })
        .transpose()?;
    let since = query
        .since
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(resolve_since)
        .transpose()?;
    // 128-char cap on `q`; longer is a 400 so an operator does
    // not drag the DB with a 10k pattern.
    let search = query.q.as_deref().map(str::trim).filter(|v| !v.is_empty());
    if let Some(s) = search {
        if s.len() > 128 {
            return Err(AppError::validation("q", "must be at most 128 characters"));
        }
    }

    let (logs, total) = AuditLogRepository::list_paginated(
        &pool,
        page,
        per_page,
        query.user_id,
        query.action.as_deref(),
        severity.as_ref().map(|s| s.as_str()),
        query.admin_only.unwrap_or(false),
        since,
        None, // end_date
        search,
    )
    .await?;

    Ok(paginated(logs, total, page, per_page, request_id))
}

// =============================================================================
// Error Log
// =============================================================================

/// Query parameters for the in-memory error log view.
#[derive(Debug, Deserialize)]
pub struct ErrorLogsQuery {
    /// Exact-match category filter (e.g. `rate_limit`). Absent -> all errors.
    pub category: Option<String>,
    /// Cap on how many newest entries to return (defaults to the full buffer,
    /// hard-capped at the buffer capacity).
    pub limit: Option<usize>,
}

/// Envelope for the error-log response: the entries plus the buffer's live
/// size and capacity, so the view can show "showing N of CAP (rotated)".
#[derive(Debug, Serialize)]
pub struct ErrorLogsResponse {
    pub entries: Vec<crate::error_log::ErrorLogEntry>,
    /// Entries matching the filter before `limit` truncation.
    pub matched: usize,
    /// Total entries currently held (all categories).
    pub buffered: usize,
    /// Maximum entries retained before rotation.
    pub capacity: usize,
}

// SPEC-10.7.5: in-memory ERROR ring buffer view.
/// GET /v1/admin/logs
/// Return the newest-first ERROR-level events from the in-memory ring buffer,
/// optionally filtered by category. Admin-only via [`AdminUser`].
pub async fn get_error_logs(
    req: HttpRequest,
    _admin: AdminUser,
    logs: web::Data<crate::error_log::ErrorLogBuffer>,
    query: web::Query<ErrorLogsQuery>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    let mut entries = logs.snapshot(query.category.as_deref());
    let matched = entries.len();
    if let Some(limit) = query.limit {
        entries.truncate(limit.min(logs.capacity()));
    }

    Ok(success(
        ErrorLogsResponse {
            entries,
            matched,
            buffered: logs.len(),
            capacity: logs.capacity(),
        },
        request_id,
    ))
}

// =============================================================================
// Seed data import / export
// =============================================================================

// SPEC-10.8.1: downloadable seed export.
/// GET /v1/admin/seed/export
/// Serialize the current seed-owned data to the canonical seed format and
/// return it as a downloadable JSON file. Read-only; admin-gated.
pub async fn export_seed_data(
    _admin: AdminUser,
    pool: web::Data<PgPool>,
) -> Result<HttpResponse, AppError> {
    let file = crate::seed::export(pool.get_ref(), crate::seed::SEED_EMAIL_DOMAIN)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?;
    let body =
        serde_json::to_string_pretty(&file).map_err(|e| AppError::internal(e.to_string()))?;
    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .insert_header((
            "content-disposition",
            "attachment; filename=\"seed-export.json\"",
        ))
        .body(body))
}

#[derive(Debug, Deserialize)]
pub struct ImportQuery {
    /// Load a named embedded template instead of the request body.
    pub template: Option<String>,
}

/// One embedded template plus its section counts, for the setup picker.
#[derive(Debug, Serialize)]
pub struct SeedTemplateInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub groups: usize,
    pub applications: usize,
    pub users: usize,
    pub entitlements: usize,
    pub feedback: usize,
}

// SPEC-10.8.2: template picker data.
/// GET /v1/admin/seed/templates
/// List the embedded seed templates (name, description, section counts) for the
/// first-run setup picker. Admin-gated.
pub async fn list_seed_templates(
    req: HttpRequest,
    _admin: AdminUser,
) -> Result<HttpResponse, AppError> {
    // A malformed embedded template is skipped rather than 500-ing the list
    // (a test asserts every one parses, so this never drops one in practice).
    // the previous `filter_map(.ok)` swallowed the parse
    // error entirely, so a bad template would silently vanish. Log at
    // error with the template name before the skip; the list stays
    // partial so a broken template does not take the picker offline.
    let templates: Vec<SeedTemplateInfo> = crate::seed::SEED_TEMPLATES
        .iter()
        .filter_map(|t| match crate::seed::parse(t.json) {
            Ok(f) => Some((t, f)),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    template = %t.name,
                    "list_seed_templates: embedded template failed to parse; skipped"
                );
                None
            }
        })
        .map(|(t, f)| SeedTemplateInfo {
            name: t.name,
            description: t.description,
            groups: f.application_groups.len(),
            applications: f.applications.len(),
            users: f.users.len(),
            entitlements: f.entitlements.len(),
            feedback: f.feedback.len(),
        })
        .collect();
    Ok(success(templates, get_request_id(&req)))
}

// SPEC-10.8.3, SPEC-10.8.4: refused in production before any data is read.
/// POST /v1/admin/seed/import
/// Load a canonical seed file through the shared loader. The data comes from a
/// named embedded template (`?template=<name>`) when given, otherwise
/// the request body. Blocked on production/unset environments so demo data can
/// never land in prod, even though only an admin can reach this. Idempotent.
pub async fn import_seed_data(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    query: web::Query<ImportQuery>,
    body: String,
) -> Result<HttpResponse, AppError> {
    crate::seed::seed_guard(&config.environment, true)
        .map_err(|e| AppError::bad_request(e.to_string()))?;
    let json: &str = match &query.template {
        Some(name) => {
            crate::seed::find_template(name)
                .ok_or_else(|| AppError::bad_request(format!("unknown seed template '{name}'")))?
                .json
        }
        None => &body,
    };
    let file = crate::seed::parse(json).map_err(|e| AppError::bad_request(e.to_string()))?;
    let summary = crate::seed::load(pool.get_ref(), &file)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?;
    let request_id = get_request_id(&req);
    Ok(success(
        serde_json::json!({
            "groups": summary.groups,
            "applications": summary.applications,
            "users": summary.users,
            "entitlements": summary.entitlements,
            "feedback": summary.feedback,
        }),
        request_id,
    ))
}

// =============================================================================
// Dashboard Stats
// =============================================================================

/// Dashboard statistics response. `Default` yields an all-zero snapshot the
/// system-health endpoint surfaces when the DB sub-query behind
/// `collect_dashboard_stats` fails, so the health report can still ship as
/// `degraded` instead of failing the whole endpoint (/
/// SPEC-10.9.4).
#[derive(Debug, Serialize, Default)]
pub struct DashboardStats {
    pub total_users: i64,
    pub active_members: i64,
    pub past_due_members: i64,
    pub grace_period_members: i64,
    pub total_applications: i64,
    pub active_applications: i64,
}

// SPEC-10.7.6: shared with the health report so the two cannot drift; errors propagate.
/// GET /v1/admin/stats
/// Get dashboard statistics
/// Collect the dashboard user/application counts. Shared by `get_dashboard_stats`
/// and `get_system_health` so the two never drift, and every DB error propagates
/// (no `.ok().flatten()` swallowing).
async fn collect_dashboard_stats(pool: &PgPool) -> Result<DashboardStats, AppError> {
    // Get user counts by status
    let total_users: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE deleted_at IS NULL")
        .fetch_one(pool)
        .await?;

    let active_members: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM users WHERE membership_status = 'active' AND deleted_at IS NULL",
    )
    .fetch_one(pool)
    .await?;

    let past_due_members: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM users WHERE membership_status = 'past_due' AND deleted_at IS NULL",
    )
    .fetch_one(pool)
    .await?;

    let grace_period_members: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM users WHERE membership_status = 'grace_period' AND deleted_at IS NULL",
    )
    .fetch_one(pool)
    .await?;

    let total_applications: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM applications")
        .fetch_one(pool)
        .await?;

    let active_applications: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM applications WHERE is_active = TRUE")
            .fetch_one(pool)
            .await?;

    Ok(DashboardStats {
        total_users: total_users.0,
        active_members: active_members.0,
        past_due_members: past_due_members.0,
        grace_period_members: grace_period_members.0,
        total_applications: total_applications.0,
        active_applications: active_applications.0,
    })
}

// SPEC-10.7.6: dashboard counts handler.
pub async fn get_dashboard_stats(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    let stats = collect_dashboard_stats(pool.get_ref()).await?;

    Ok(success(stats, request_id))
}

// =============================================================================
// User Actions (Reset Password, Impersonate)
// =============================================================================

// SPEC-10.2.12, SPEC-10.2.14: admin-triggered reset email with a one-hour token.
/// POST /v1/admin/users/{user_id}/reset-password
/// Trigger a password reset email for a user
pub async fn admin_reset_password(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    email_service: web::Data<Arc<EmailService>>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();
    let admin_user_id = admin.0.sub;

    // JwtService is registered as a bare `Arc<JwtService>` (not `web::Data`),
    // so read it from app_data directly - the documented canonical path.
    let jwt_service = req
        .app_data::<Arc<JwtService>>()
        .ok_or_else(|| AppError::internal("JWT service not configured"))?;

    // Find the user
    let user = UserRepository::find_by_id(&pool, user_id)
        .await?
        .ok_or(AppError::not_found("User"))?;

    // SPEC-8.11.5: refuse before minting the token. The email service
    // short-circuits a suppressed recipient to `Ok(())`, so without this
    // check an admin would see the reset "succeed", no mail would be on
    // its way, and only the mail audit log would record that the address
    // was suppressed. Name it inline.
    if email_service.is_address_suppressed(&user.email).await? {
        return Err(AppError::validation(
            "email",
            "This user's email address is on the suppression list \
             (a hard bounce or a spam complaint). No reset mail was sent; \
             lift the suppression on the Integrations page first.",
        ));
    }

    // Generate password reset token
    let raw_token = uuid::Uuid::new_v4().to_string();
    let token_hash = jwt_service.hash_token(&raw_token);
    let expires_at = Utc::now() + Duration::hours(1);

    TokenRepository::create_password_reset_token(
        &pool,
        CreatePasswordResetToken {
            user_id,
            token_hash,
            expires_at,
            ip_address: None,
        },
    )
    .await?;

    // Send password reset email. Admin-initiated, so there is no requester IP
    // and no location to show.
    email_service
        .send_password_reset(&user.email, &raw_token, None)
        .await?;

    // Log admin action
    let audit_log = CreateAuditLog::new(AuditAction::AdminPasswordReset)
        .with_actor(admin_user_id, &admin.0.email, &admin.0.role)
        .with_resource("user", user_id)
        .with_metadata(serde_json::json!({
            "target_user_id": user_id,
            "target_email": user.email
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(success_no_data(request_id))
}

// SPEC-10.2.13: plain admin, never self; audited.
/// POST /v1/admin/users/{user_id}/impersonate
/// Generate tokens to impersonate a user
pub async fn impersonate_user(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let target_user_id = path.into_inner();
    let admin_user_id = admin.0.sub;

    // JwtService is registered as a bare `Arc<JwtService>` (not `web::Data`),
    // so read it from app_data directly - the documented canonical path.
    let jwt_service = req
        .app_data::<Arc<JwtService>>()
        .ok_or_else(|| AppError::internal("JWT service not configured"))?;

    // Prevent self-impersonation
    if admin_user_id == target_user_id {
        return Err(AppError::validation(
            "user_id",
            "Cannot impersonate yourself",
        ));
    }

    // Find the target user
    let target_user = UserRepository::find_by_id(&pool, target_user_id)
        .await?
        .ok_or(AppError::not_found("User"))?;

    // Generate access token for target user
    let access_token = jwt_service.create_access_token(&target_user)?;

    // Generate refresh token
    let (refresh_token, token_hash) = jwt_service.create_refresh_token(target_user.id)?;
    let expires_at = Utc::now() + Duration::days(30);

    TokenRepository::create_refresh_token(
        &pool,
        CreateRefreshToken {
            user_id: target_user.id,
            token_hash,
            device_info: Some("Admin impersonation".to_string()),
            ip_address: None,
            expires_at,
        },
    )
    .await?;

    // Log admin action
    let audit_log = CreateAuditLog::new(AuditAction::AdminUserImpersonated)
        .with_actor(admin_user_id, &admin.0.email, &admin.0.role)
        .with_resource("user", target_user_id)
        .with_metadata(serde_json::json!({
            "target_user_id": target_user_id,
            "target_email": target_user.email,
            "admin_id": admin_user_id
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(success(
        serde_json::json!({
            "access_token": access_token,
            "refresh_token": refresh_token,
            "user": UserResponse::from(target_user)
        }),
        request_id,
    ))
}

// =============================================================================
// Notifications
// =============================================================================

/// Query parameters for listing notifications
#[derive(Debug, Deserialize)]
pub struct ListNotificationsQuery {
    pub page: Option<i32>,
    pub per_page: Option<i32>,
    pub unread: Option<bool>,
}

// SPEC-10.7.7: unread branch pages in memory with a saturating offset.
/// GET /v1/admin/notifications
/// List admin notifications
pub async fn list_notifications(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    query: web::Query<ListNotificationsQuery>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);

    // honour page/per_page on the unread branch too. The
    // previous shape fetched every unread row, truncated to the first
    // `per_page` client-side (via `paginated`'s positional args), and
    // returned a `per_page: 100` envelope regardless of the caller's
    // actual query - so a response of 300 unread rows claimed `per_page: 100`
    // and ignored a `?per_page=10` input. Slicing the full fetch keeps the
    // behavioural change minimal and leaves `list_unread`'s signature
    // untouched for other callers; a follow-up can push the LIMIT/OFFSET
    // into the SQL once an index-friendly plan is picked.
    if query.unread.unwrap_or(false) {
        let notifications = NotificationRepository::list_unread(&pool).await?;
        let total = notifications.len() as i64;
        let start = (page as i64 - 1)
            .saturating_mul(per_page as i64)
            .max(0)
            .min(usize::MAX as i64) as usize;
        let page_items: Vec<_> = notifications
            .into_iter()
            .skip(start)
            .take(per_page as usize)
            .collect();
        return Ok(paginated(page_items, total, page, per_page, request_id));
    }

    let (notifications, total) =
        NotificationRepository::list_paginated(&pool, page, per_page).await?;

    Ok(paginated(notifications, total, page, per_page, request_id))
}

// SPEC-10.7.8: mark one read for the acting admin.
/// POST /v1/admin/notifications/{notification_id}/read
/// Mark a notification as read
pub async fn mark_notification_read(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let notification_id = path.into_inner();

    NotificationRepository::mark_as_read(&pool, notification_id, admin.0.sub).await?;

    Ok(success_no_data(request_id))
}

// SPEC-10.7.8: mark all read for the acting admin.
/// POST /v1/admin/notifications/read-all
/// Mark all notifications as read
pub async fn mark_all_notifications_read(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    NotificationRepository::mark_all_as_read(&pool, admin.0.sub).await?;

    Ok(success_no_data(request_id))
}

// =============================================================================
// System Health
// =============================================================================

/// System health response
#[derive(Debug, Serialize)]
pub struct SystemHealth {
    pub status: String,
    pub database: HealthStatus,
    pub uptime_seconds: u64,
    pub version: String,
    /// short git commit hash the binary was built from, from
    /// `build.rs`'s `GIT_COMMIT` env. `"unknown"` for a local build with no
    /// git context (same fallback the build script emits).
    pub git_commit: String,
    /// `git describe --tags --always --dirty` at build time.
    /// On a tagged commit this matches the release tag (`v0.19.0`);
    /// otherwise it includes a commit count plus the short hash.
    pub git_tag: String,
    /// UTC ISO-8601 timestamp of the build, from `build.rs`'s
    /// `BUILD_DATE` env.
    pub build_date: String,
    /// live Postgres connection pool size (`PgPool::size`) and
    /// idle count (`PgPool::num_idle`). A pool near its ceiling under light
    /// load points at a connection leak before `acquire` starts timing out.
    pub db_pool_size: u32,
    pub db_pool_idle: usize,
    /// age/staleness of the offline IP datasets (IP2Location for
    /// login country, IP2Proxy for ASN/VPN enrichment), so a missed refresh is
    /// visible to an admin.
    pub datasets: Vec<DatasetHealth>,
}

/// Health status for a component
#[derive(Debug, Serialize)]
pub struct HealthStatus {
    pub status: String,
    pub latency_ms: Option<u64>,
    pub message: Option<String>,
}

/// One offline dataset's freshness. The `.BIN` is provisioned and
/// refreshed outside the app (see `scripts/refresh-ip2-datasets.nu`); this only
/// reports what is on disk so a stale or missing file surfaces in admin.
#[derive(Debug, Serialize)]
pub struct DatasetHealth {
    pub name: String,
    pub env_var: String,
    /// The path env var is set to a non-empty value.
    pub configured: bool,
    /// The file at that path is readable (so `age_days` is populated).
    pub present: bool,
    /// Whole days since the file's mtime, or `None` when unconfigured/unreadable.
    pub age_days: Option<i64>,
    /// Configured, present, and older than the refresh cadence allows.
    pub stale: bool,
}

// SPEC-10.9.6: stale threshold.
/// IP2Location / IP2Proxy LITE datasets refresh about monthly, so flag one stale
/// once it is older than this. Gives a missed monthly refresh a week of grace
/// before it lights up.
const DATASET_STALE_AFTER_DAYS: i64 = 40;

fn dataset_is_stale(age_days: Option<i64>) -> bool {
    matches!(age_days, Some(d) if d > DATASET_STALE_AFTER_DAYS)
}

// SPEC-10.9.6: unset, unreadable or future mtime reads as no age.
/// Whole days since the mtime of the file at `path`, or `None` if it cannot be
/// read (unset path, missing file, or a future mtime from clock skew).
fn dataset_age_days(path: &str) -> Option<i64> {
    let mtime = std::fs::metadata(path).ok()?.modified().ok()?;
    let age = std::time::SystemTime::now().duration_since(mtime).ok()?;
    Some((age.as_secs() / 86_400) as i64)
}

// SPEC-10.9.6: configured, present, age and stale of one dataset.
/// Build a [`DatasetHealth`] from a configured `.BIN` path (or `None`).
fn dataset_health(name: &str, env_var: &str, path: Option<&str>) -> DatasetHealth {
    let path = path.map(str::trim).filter(|p| !p.is_empty());
    let configured = path.is_some();
    let age_days = path.and_then(dataset_age_days);
    let present = age_days.is_some();
    DatasetHealth {
        name: name.to_string(),
        env_var: env_var.to_string(),
        configured,
        present,
        age_days,
        stale: dataset_is_stale(age_days),
    }
}

// =============================================================================
// Admin Invites
// =============================================================================

/// Request body for creating an admin invite
#[derive(Debug, Deserialize)]
pub struct CreateAdminInviteRequest {
    pub email: String,
}

/// Query parameters for listing admin invites
#[derive(Debug, Deserialize)]
pub struct ListAdminInvitesQuery {
    pub page: Option<i32>,
    pub per_page: Option<i32>,
    /// derived-state filter. One of `pending`, `accepted`,
    /// `revoked`, `expired`; anything else is a 400.
    pub status: Option<String>,
    /// email substring filter. 128-char cap; longer is a
    /// 400.
    pub email: Option<String>,
}

// SPEC-10.8.5: invite email is sent in the background and its failure is logged.
/// POST /v1/admin/invites
/// Create an admin invite and send email
pub async fn create_admin_invite(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    auth_service: web::Data<Arc<AuthService>>,
    email_service: web::Data<Arc<EmailService>>,
    body: web::Json<CreateAdminInviteRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let ip_address = crate::middleware::extract_client_ip(&req);

    // Validate email format
    crate::validation::validate_email(&body.email)?;

    let token = auth_service
        .create_admin_invite(
            body.email.clone(),
            admin.0.sub,
            &admin.0.email,
            &admin.0.role,
            ip_address,
        )
        .await?;

    // Send invite email (in background per SPEC-10.8.5);: no raw
    // email in logs, correlate via the initiating admin id.
    let email = body.email.clone();
    let email_svc = email_service.get_ref().clone();
    let initiator = admin.0.sub;
    tokio::spawn(async move {
        if let Err(e) = email_svc.send_admin_invite(&email, &token).await {
            tracing::error!(
                error = %e,
                admin_id = %initiator,
                "Failed to send admin invite email"
            );
        }
    });

    Ok(created(
        serde_json::json!({ "email": body.email }),
        request_id,
    ))
}

// SPEC-10.8.6: closed status set and bounded email filter.
/// GET /v1/admin/invites
/// List admin invites with pagination
pub async fn list_admin_invites(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    query: web::Query<ListAdminInvitesQuery>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);

    // validate `status` against the closed set so an unknown
    // value is a per-field 400 rather than silently returning the full
    // (unfiltered) list.
    let status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    if let Some(s) = status {
        match s {
            "pending" | "accepted" | "revoked" | "expired" => {}
            _ => {
                return Err(AppError::validation(
                    "status",
                    "must be one of pending, accepted, revoked, expired",
                ));
            }
        }
    }
    let email = query
        .email
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    if let Some(e) = email {
        if e.len() > 128 {
            return Err(AppError::validation(
                "email",
                "must be at most 128 characters",
            ));
        }
    }

    let (invites, total) =
        InviteRepository::list_filtered(&pool, page, per_page, status, email).await?;

    Ok(paginated(invites, total, page, per_page, request_id))
}

// SPEC-10.8.7: verified-admin revoke.
/// DELETE /v1/admin/invites/{invite_id}
/// Revoke a pending admin invite
pub async fn revoke_admin_invite(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    auth_service: web::Data<Arc<AuthService>>,
    path: web::Path<uuid::Uuid>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let invite_id = path.into_inner();

    auth_service
        .revoke_admin_invite(invite_id, admin.0.sub, &admin.0.email, &admin.0.role)
        .await?;

    Ok(success_no_data(request_id))
}

// SPEC-10.9.4, SPEC-10.9.5, SPEC-10.9.6: database probe, build info, dataset age.
/// GET /v1/admin/health
/// Get system health status
pub async fn get_system_health(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    server_start: web::Data<std::time::Instant>,
    config: web::Data<Config>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);

    // Check database health
    let db_start = std::time::Instant::now();
    let db_health = match sqlx::query("SELECT 1").execute(pool.get_ref()).await {
        Ok(_) => HealthStatus {
            status: "healthy".to_string(),
            latency_ms: Some(db_start.elapsed().as_millis() as u64),
            message: None,
        },
        Err(e) => HealthStatus {
            status: "unhealthy".to_string(),
            latency_ms: None,
            message: Some(e.to_string()),
        },
    };

    // Reuse the dashboard counts (no duplicated SQL) and surface the recent
    // audit-log volume.
    //
    // / SPEC-10.9.4: the stats and recent-logs queries used to
    // propagate with `?`, which meant an unhealthy database made the whole
    // endpoint fail first and the `degraded`/`unhealthy` branch never
    // shipped. Surface those failures into the degraded report instead:
    // the stats block carries zeros (plus a log line), and `overall_status`
    // degrades whenever any sub-query failed, not only when `SELECT 1`
    // did.
    let (stats, stats_ok) = match collect_dashboard_stats(pool.get_ref()).await {
        Ok(s) => (s, true),
        Err(e) => {
            tracing::warn!(error = %e, "system_health: collect_dashboard_stats failed; reporting zeros under `degraded`");
            (DashboardStats::default(), false)
        }
    };
    let (recent_logs_count, recent_logs_ok) = match sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM audit_logs WHERE created_at > NOW() - INTERVAL '1 hour'",
    )
    .fetch_one(pool.get_ref())
    .await
    {
        Ok((n,)) => (n, true),
        Err(e) => {
            tracing::warn!(error = %e, "system_health: recent audit-log count failed; reporting 0 under `degraded`");
            (0, false)
        }
    };

    let overall_status = if db_health.status == "healthy" && stats_ok && recent_logs_ok {
        "healthy"
    } else {
        "degraded"
    };
    let recent_logs = (recent_logs_count,);

    // dataset freshness. Read-only (the.BIN is refreshed out of
    // band by scripts/refresh-ip2-datasets.nu); this just reports the on-disk age.
    let datasets = vec![
        dataset_health(
            "IP2Location (login country)",
            "IP2LOCATION_DB_PATH",
            config.ip2location_db_path.as_deref(),
        ),
        dataset_health(
            "IP2Proxy (ASN / VPN enrichment)",
            "IP2PROXY_DB_PATH",
            config.ip2proxy_db_path.as_deref(),
        ),
    ];

    let health = SystemHealth {
        status: overall_status.to_string(),
        database: db_health,
        uptime_seconds: server_start.elapsed().as_secs(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        git_commit: env!("GIT_COMMIT").to_string(),
        git_tag: env!("GIT_TAG").to_string(),
        build_date: env!("BUILD_DATE").to_string(),
        db_pool_size: pool.size(),
        db_pool_idle: pool.num_idle(),
        datasets,
    };

    let response = serde_json::json!({
        "health": health,
        "stats": {
            "total_users": stats.total_users,
            "active_members": stats.active_members,
            "audit_logs_last_hour": recent_logs.0,
        },
    });

    Ok(success(response, request_id))
}

// SPEC-10.9.7: classified integration state from runtime signals.
/// GET /v1/admin/integrations
///
/// each integration's Configured / Unconfigured / Failing state for
/// the admin System Status page. The classification is pure and lives in
/// `bunyip_domain::services::integration_status`; this handler only gathers the
/// runtime signals from `Config` and the governed-secrets survey. Secret presence
/// comes from the declared provider (the survey), and an empty value counts as
/// absent so a blank SMTP password reads as `Failing` rather than `Configured`.
pub async fn get_integration_status(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    mailer_webhook_secret: web::Data<crate::handlers::mailer::MailerWebhookSecret>,
    update_checker: web::Data<Arc<crate::version::UpdateChecker>>,
) -> Result<HttpResponse, AppError> {
    use bunyip_domain::config::{GovernedSecret, SecretsProvider};
    use bunyip_domain::services::{integration_statuses, InfisicalClient, IntegrationSignals};

    let request_id = get_request_id(&req);
    let key_set = config.app_key_set();

    // Inspect Infisical only when the deployment has it enabled or declares it as
    // the provider of record, matching the boot / `secrets-status` posture.
    let probe = if config.infisical.enabled || config.secrets_provider == SecretsProvider::Infisical
    {
        crate::secrets::InfisicalProbe::Inspect
    } else {
        crate::secrets::InfisicalProbe::Skip
    };
    let survey = crate::secrets::survey(pool.get_ref(), config.get_ref(), &key_set, probe).await?;
    let present =
        |secret: GovernedSecret| survey.value(secret).is_some_and(|v| !v.trim().is_empty());

    // the 4 gated capabilities the classifier previously missed.
    let update_status = update_checker.status().await;
    let mokosh_webhook_configured = ApplicationRepository::find_by_slug(&pool, "mokosh")
        .await?
        .is_some_and(|app| app.webhook_url.is_some_and(|url| !url.trim().is_empty()));
    let mokosh_backup_url_set =
        std::env::var("MOKOSH_BACKUP_API_URL").is_ok_and(|v| !v.trim().is_empty());
    let mirzam = MirzamConfigRepository::get(&pool).await?;

    let signals = IntegrationSignals {
        secrets_provider: config.secrets_provider,
        // SPEC-8.21.3: "no SMTP host is set" means the configured host is
        // the `"localhost"` loader default. Without this matched check the
        // Email integration always reported `smtp_host_set = true` because
        // `config.email.smtp_host` falls back to `"localhost"` (see
        // `crates/bunyip-domain/src/config.rs::has_smtp`), so an unconfigured
        // deployment rendered as "Failing" instead of "Unconfigured".
        smtp_host_set: {
            let host = config.email.smtp_host.trim();
            !host.is_empty() && host != "localhost"
        },
        smtp_password_present: present(GovernedSecret::SmtpPassword),
        stripe_secret_present: present(GovernedSecret::StripeSecretKey),
        stripe_webhook_present: present(GovernedSecret::StripeWebhookSecret),
        // Both the switch and the host have to be set before the support
        // inbox counts as configured: a host with the switch off is a stashed
        // draft, and a switch on with no host cannot connect anywhere.
        imap_configured: config.email.imap_enabled && !config.email.imap_host.trim().is_empty(),
        imap_password_present: present(GovernedSecret::SupportImapPassword),
        infisical_enabled: config.infisical.enabled,
        infisical_complete: InfisicalClient::from_settings(&config.infisical).is_some(),
        infisical_is_provider: config.secrets_provider == SecretsProvider::Infisical,
        forgejo_base_set: config
            .download
            .forgejo_base_url
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty()),
        forgejo_token_present: config
            .download
            .forgejo_api_token
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty()),
        oci_enabled: config.oci.enabled,
        oci_service_set: !config.oci.service.trim().is_empty(),
        ip2location_set: config
            .ip2location_db_path
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty()),
        ip2proxy_set: config
            .ip2proxy_db_path
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty()),
        mailer_webhook_secret_present: mailer_webhook_secret
            .0
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty()),
        update_check_enabled: update_status.enabled,
        update_check_failing: update_status.error.is_some(),
        mokosh_webhook_configured,
        mokosh_backup_url_set,
        mirzam_enabled: mirzam.enabled,
        mirzam_settings_complete: mirzam.settings_complete(),
        mirzam_token_present: present(GovernedSecret::MirzamApiToken),
        mirzam_last_error: mirzam.last_error.clone(),
    };

    let response = serde_json::json!({ "integrations": integration_statuses(&signals) });
    Ok(success(response, request_id))
}

// =============================================================================
// Stripe Config
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct UpdateStripeConfigRequest {
    pub secret_key: Option<String>,
    pub webhook_secret: Option<String>,
    pub app_tag: Option<String>,
    // non-secret checkout knobs. Empty string == "no change".
    pub success_url: Option<String>,
    pub cancel_url: Option<String>,
    pub trial_period_days: Option<i32>,
}

// SPEC-10.10.1: masked config, secrets read from the declared provider.
/// GET /v1/admin/stripe
/// Returns the current Stripe config with secrets masked.: the
/// non-secret columns come from the DB row; the two secrets come from the
/// provider `SECRETS_STORAGE` declares, so the masked hints describe what the running
/// service uses rather than what the database happens to still hold.
pub async fn get_stripe_config(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    app_key_set: web::Data<EncryptionKeySet>,
) -> Result<HttpResponse, AppError> {
    use crate::config::GovernedSecret;

    let request_id = get_request_id(&req);

    let db = StripeConfigRepository::get(&pool).await?;
    let secret_key = crate::secrets::read_secret(
        &pool,
        &config,
        &app_key_set,
        GovernedSecret::StripeSecretKey,
    )
    .await?;
    let webhook_secret = crate::secrets::read_secret(
        &pool,
        &config,
        &app_key_set,
        GovernedSecret::StripeWebhookSecret,
    )
    .await?;

    Ok(success(
        StripeConfigResponse::from_provider(
            &db,
            config.secrets_provider,
            secret_key.as_deref(),
            webhook_secret.as_deref(),
        ),
        request_id,
    ))
}

// SPEC-10.10.2, SPEC-10.10.3, SPEC-10.10.4, SPEC-10.10.5, SPEC-10.10.6, SPEC-10.10.7: provider-aware save.
/// PUT /v1/admin/stripe
/// Updates Stripe config. Only fields with a non-empty value are written; omitted or
/// empty-string fields leave the existing DB value unchanged.
pub async fn update_stripe_config(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    app_key_set: web::Data<EncryptionKeySet>,
    stripe_service: web::Data<Arc<StripeService>>,
    pricing_cache: web::Data<Arc<crate::handlers::PricingCache>>,
    body: web::Json<UpdateStripeConfigRequest>,
) -> Result<HttpResponse, AppError> {
    use crate::config::{GovernedSecret, SecretsProvider};

    let request_id = get_request_id(&req);

    // Treat empty strings the same as None - user left the field blank
    let secret_key_plain = body.secret_key.as_deref().filter(|s| !s.is_empty());
    let webhook_secret_plain = body.webhook_secret.as_deref().filter(|s| !s.is_empty());

    // the two secrets are written to the ONE declared provider. The
    // non-secret fields below (app tag, checkout URLs, trial length) stay
    // editable in every mode.
    let provider = config.secrets_provider;
    if !provider.is_writable() {
        if secret_key_plain.is_some() {
            return Err(crate::secrets::read_only_provider_error(
                GovernedSecret::StripeSecretKey,
            ));
        }
        if webhook_secret_plain.is_some() {
            return Err(crate::secrets::read_only_provider_error(
                GovernedSecret::StripeWebhookSecret,
            ));
        }
    }
    let app_tag = body
        .app_tag
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    // checkout knobs. Empty string == "no change" (COALESCE).
    let success_url = body
        .success_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let cancel_url = body
        .cancel_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(days) = body.trial_period_days {
        if !(0..=365).contains(&days) {
            return Err(AppError::validation(
                "trial_period_days",
                "Must be between 0 and 365",
            ));
        }
    }

    // Encrypt secrets before storing, but ONLY when the database IS the declared
    // provider; in `infisical` mode the ciphertext columns stay untouched.
    let db_is_the_provider = provider == SecretsProvider::Database;
    let (secret_key_enc, secret_key_nonce, key_version) = match secret_key_plain {
        Some(sk) if db_is_the_provider => {
            let (ct, nonce, ver) = encrypt_secret(&app_key_set, sk)?;
            (Some(ct), Some(nonce), ver)
        }
        _ => (None, None, app_key_set.current_version),
    };
    let (webhook_secret_enc, webhook_secret_nonce) = match webhook_secret_plain {
        Some(ws) if db_is_the_provider => {
            let (ct, nonce, _) = encrypt_secret(&app_key_set, ws)?;
            (Some(ct), Some(nonce))
        }
        _ => (None, None),
    };

    // Infisical mode writes through FIRST, so a failed upsert aborts the save
    // with its underlying cause: no row change, no reload, no reported success.
    if provider == SecretsProvider::Infisical {
        for (secret, value) in [
            (GovernedSecret::StripeSecretKey, secret_key_plain),
            (GovernedSecret::StripeWebhookSecret, webhook_secret_plain),
        ] {
            if let Some(value) = value {
                crate::secrets::write_secret(
                    &pool,
                    &config,
                    &app_key_set,
                    provider,
                    secret,
                    value,
                    Some(admin.0.sub),
                )
                .await?;
            }
        }
    }

    let updated = StripeConfigRepository::update(
        &pool,
        secret_key_enc,
        secret_key_nonce,
        webhook_secret_enc,
        webhook_secret_nonce,
        admin.0.sub,
        key_version,
        app_tag.clone(),
        success_url,
        cancel_url,
        body.trial_period_days,
    )
    .await?;

    // Hot-reload the live StripeService so new API calls use the updated keys.
    // the reload reads the secrets back from the declared provider,
    // so `database` and `infisical` saves take effect identically.
    let new_config =
        crate::secrets::stripe_runtime_config(&pool, &config, &app_key_set, &updated).await?;
    stripe_service.reload(new_config);
    tracing::info!(
        secrets_provider = %provider,
        "Stripe service reloaded with updated config"
    );

    // the secret key and the app tag both decide which prices
    // /pricing can see, so a save takes effect on the next load rather than
    // after the TTL.
    pricing_cache.invalidate();

    // bootstrap a default app-tagged product + recurring
    // price when no app-tagged price exists yet. Closes the silent-400
    // gotcha from BUNYIP-A-5 gotcha 3 - a fresh Stripe account no
    // longer needs an out-of-band `stripe products create` step to
    // make the Subscribe button work. Idempotent; a re-save when a
    // price already exists is a no-op. Failure to bootstrap does NOT
    // fail the config save (the keys are still valid and the admin can
    // create the product by hand); the failure is logged.
    let bootstrap_created = match stripe_service.bootstrap_default_product_if_missing().await {
        Ok(Some((product, price))) => {
            tracing::info!(
                product_id = %product.id,
                price_id = %price.id,
                "bootstrapped default Stripe product + price"
            );
            Some((product.id, price.id))
        }
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(error = %e, "bootstrap_default_product failed; admin must create product manually");
            None
        }
    };

    let audit_log = CreateAuditLog::new(AuditAction::AdminStripeConfigUpdated)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_metadata(serde_json::json!({
            "fields_updated": {
                "secret_key": secret_key_plain.is_some(),
                "webhook_secret": webhook_secret_plain.is_some(),
                "app_tag": app_tag,
            },
            // which provider the secrets went to. Writing to
            // Infisical loses the row's updated_by attribution, so this entry is
            // the in-app trail for that mode. The metadata key stays
            // `secret_store`: audit rows already on disk carry it.
            "secret_store": (secret_key_plain.is_some() || webhook_secret_plain.is_some())
                .then(|| provider.as_str()),
            // surface the auto-bootstrap outcome in the
            // audit log so an operator chasing the "where did this
            // product come from" question can trace it to the config
            // save that produced it.
            "bootstrap": bootstrap_created.as_ref().map(|(p, pr)| serde_json::json!({
                "product_id": p,
                "price_id": pr,
            })),
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    let secret_key = crate::secrets::read_secret(
        &pool,
        &config,
        &app_key_set,
        GovernedSecret::StripeSecretKey,
    )
    .await?;
    let webhook_secret = crate::secrets::read_secret(
        &pool,
        &config,
        &app_key_set,
        GovernedSecret::StripeWebhookSecret,
    )
    .await?;
    Ok(success(
        StripeConfigResponse::from_provider(
            &updated,
            provider,
            secret_key.as_deref(),
            webhook_secret.as_deref(),
        ),
        request_id,
    ))
}

// =============================================================================
// Subscription Management
// =============================================================================

// SPEC-10.3.7: 2FA gate body for lifetime grant and revoke.
/// the acting admin's current 2FA code, required on both lifetime
/// grant and revoke since they have the exact billing-consequential effect
/// `set_user_tier` requires it for.
#[derive(Debug, Deserialize)]
pub struct LifetimeMembershipRequest {
    pub totp_code: String,
}

// SPEC-10.3.7, SPEC-10.3.8, SPEC-10.3.2, SPEC-10.2.14: 2FA before any mutation.
/// POST /v1/admin/users/{user_id}/lifetime
/// Grant lifetime membership to a user.
/// Creates a $0 Stripe subscription so the user receives invoices.
pub async fn grant_lifetime_membership(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
    tier_config: web::Data<Arc<std::sync::RwLock<TierConfig>>>,
    bus: web::Data<Arc<EventBus>>,
    totp_service: web::Data<Arc<TotpService>>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<LifetimeMembershipRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    // 2FA gate, BEFORE any mutation, mirroring set_user_tier so a
    // cancelled or wrong code leaves lifetime_member and the $0 invoice
    // subscription untouched.
    // log the swallowed cause before mapping to the generic
    // "2FA must be enabled" message so a DB failure is attributable.
    let totp_valid = totp_service
        .verify_code(admin.0.sub, body.totp_code.trim())
        .await
        .map_err(|e| {
            tracing::warn!(
                user_id = %admin.0.sub,
                error = %e,
                "grant lifetime membership: totp verify_code failed"
            );
            AppError::validation("totp_code", "2FA must be enabled to change a tier")
        })?;
    if !totp_valid {
        return Err(AppError::validation("totp_code", "Invalid 2FA code"));
    }

    let user = UserRepository::grant_lifetime_membership(&pool, user_id, admin.0.sub).await?;

    // Create $0 Stripe subscription for invoice generation (: the
    // price id comes from the live tier config, not from env).
    if let Some(free_price_id) = live_free_price_id(&tier_config) {
        let customer_id = match user.stripe_customer_id.clone() {
            Some(id) => id,
            None => {
                let id = stripe
                    .create_customer(&user.email, user.id)
                    .await
                    .map_err(stripe_err)?;
                UserRepository::update_stripe_customer_id(pool.get_ref(), user.id, &id).await?;
                id
            }
        };
        stripe
            .create_free_subscription(&customer_id, &free_price_id)
            .await
            .map_err(stripe_err)?;
    }

    // lifetime is a privilege-elevation that feeds directly into
    // `has_member_access` ("role=admin OR lifetime_member OR ..."), gating
    // every per-app tile on the dashboard (Mokosh / Drillmark / Lets Chat).
    // Without revoking, the customer keeps seeing tiles greyed out until
    // their access token expires (15 min) - and even after that the refresh
    // remints stale claims unless every tab triggers a fresh refresh. This
    // is the exact bug the member@customer.example triage on 2026-06-19 hit.
    let sessions_revoked = revoke_user_sessions(pool.get_ref(), user_id).await?;
    // same member@customer.example bug, UX half. The revoke above
    // closes the security gap (next request 401s); the publish below
    // closes the UX gap (open tab updates without the customer having to
    // hit F5 OR be bounced to /login).
    announce_claims_changed(bus.as_ref(), user_id);

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::AdminMembershipGranted)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("user", user_id)
            .with_metadata(serde_json::json!({
                "tier": "lifetime",
                "target_email": user.email,
                "sessions_revoked": sessions_revoked,
            })),
    )
    .await?;

    Ok(success(UserResponse::from(user), request_id))
}

// SPEC-10.3.7, SPEC-10.3.9, SPEC-10.2.14: 2FA before any mutation.
/// POST /v1/admin/users/{user_id}/lifetime/revoke
pub async fn revoke_lifetime_membership(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    bus: web::Data<Arc<EventBus>>,
    totp_service: web::Data<Arc<TotpService>>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<LifetimeMembershipRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    // same 2FA gate as grant_lifetime_membership, before any mutation.
    // log the underlying cause before mapping to the generic message.
    let totp_valid = totp_service
        .verify_code(admin.0.sub, body.totp_code.trim())
        .await
        .map_err(|e| {
            tracing::warn!(
                user_id = %admin.0.sub,
                error = %e,
                "revoke lifetime membership: totp verify_code failed"
            );
            AppError::validation("totp_code", "2FA must be enabled to change a tier")
        })?;
    if !totp_valid {
        return Err(AppError::validation("totp_code", "Invalid 2FA code"));
    }

    let user = UserRepository::revoke_lifetime_membership(&pool, user_id).await?;

    // privilege-downgrade. Cut existing sessions immediately so
    // the user does not retain `lifetime_member=true` JWT claims past the
    // revoke (otherwise they'd see "Active" on every app tile for the full
    // refresh-token TTL).
    let sessions_revoked = revoke_user_sessions(pool.get_ref(), user_id).await?;
    // tell the open tab to update in place.
    announce_claims_changed(bus.as_ref(), user_id);

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::AdminMembershipRevoked)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("user", user_id)
            .with_metadata(serde_json::json!({
                "tier": "lifetime",
                "target_email": user.email,
                "sessions_revoked": sessions_revoked,
            })),
    )
    .await?;

    Ok(success(UserResponse::from(user), request_id))
}

// =============================================================================
// Admin tier change
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct SetUserTierRequest {
    /// One of `lifetime` | `free` | `early_adopter` | `standard`.
    pub tier: String,
    /// The acting admin's current 2FA code. Required: a tier move has billing
    /// consequences, so it is gated on a stronger check than the ordinary
    /// confirm dialog.
    pub totp_code: String,
}

// SPEC-10.3.10: an unknown tier is a 400, never a silent downgrade.
/// Strictly parse a destination tier. Unlike `MembershipTier::from(&str)`
/// (which defaults anything unknown to `Standard`), an unrecognised value is a
/// client error here so a typo can never silently downgrade a member.
fn parse_admin_tier(raw: &str) -> Result<MembershipTier, AppError> {
    match raw.trim() {
        "lifetime" => Ok(MembershipTier::Lifetime),
        "free" => Ok(MembershipTier::Free),
        "early_adopter" => Ok(MembershipTier::EarlyAdopter),
        "standard" => Ok(MembershipTier::Standard),
        _ => Err(AppError::validation("tier", "Unknown subscription tier")),
    }
}

// SPEC-10.3.11: invoice only when newly lifetime; sessions revoked only on a real change.
/// The side effects a tier move entails, decided purely from the 2FA result and
/// the before/after tiers so upgrade / downgrade / cancelled-2FA are unit-testable
/// without a database or Stripe. `Err` means the 2FA code failed and the caller
/// must mutate nothing (AC6). On `Ok`, `create_lifetime_invoice` is
/// true only when NEWLY moving to lifetime (mirrors `grant_lifetime_membership`'s
/// $0 invoice subscription), and `revoke_sessions` is true for any real tier
/// change because tier flips `has_member_access` inputs on the JWT claims.
#[derive(Debug, PartialEq, Eq)]
struct TierMovePlan {
    create_lifetime_invoice: bool,
    revoke_sessions: bool,
}

fn plan_admin_tier_move(
    totp_valid: bool,
    from: &MembershipTier,
    to: &MembershipTier,
) -> Result<TierMovePlan, AppError> {
    if !totp_valid {
        return Err(AppError::validation("totp_code", "Invalid 2FA code"));
    }
    Ok(TierMovePlan {
        create_lifetime_invoice: matches!(to, MembershipTier::Lifetime)
            && !matches!(from, MembershipTier::Lifetime),
        revoke_sessions: from != to,
    })
}

// SPEC-10.3.7, SPEC-10.3.10, SPEC-10.3.11, SPEC-10.3.12, SPEC-10.2.14: gated tier move.
/// POST /v1/admin/users/{user_id}/tier
/// Move any member to any configured tier, gated on the acting admin's 2FA code.
/// Slot usage is a live COUNT over `membership_tier`, so the single UPDATE in
/// `admin_set_membership_tier` debits the source tier and credits the
/// destination; no separate counter is touched.
pub async fn set_user_tier(
    req: HttpRequest,
    admin: VerifiedAdminUser,
    pool: web::Data<PgPool>,
    stripe: web::Data<Arc<StripeService>>,
    bus: web::Data<Arc<EventBus>>,
    totp_service: web::Data<Arc<TotpService>>,
    path: web::Path<uuid::Uuid>,
    body: web::Json<SetUserTierRequest>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let user_id = path.into_inner();

    // Validate the destination tier before touching anything.
    let to_tier = parse_admin_tier(&body.tier)?;

    // The before-tier, for the audit trail and the move plan.
    let before = UserRepository::find_by_id(&pool, user_id)
        .await?
        .ok_or_else(|| AppError::not_found("User"))?;
    let from_tier = MembershipTier::from(before.membership_tier.as_str());

    // 2FA gate. A missing/invalid code yields Err here, BEFORE any mutation, so
    // a cancelled or wrong code leaves the tier and every slot count unchanged.
    // log the underlying cause before mapping to the generic message.
    let totp_valid = totp_service
        .verify_code(admin.0.sub, body.totp_code.trim())
        .await
        .map_err(|e| {
            tracing::warn!(
                user_id = %admin.0.sub,
                error = %e,
                "set_user_tier: totp verify_code failed"
            );
            AppError::validation("totp_code", "2FA must be enabled to change a tier")
        })?;
    let plan = plan_admin_tier_move(totp_valid, &from_tier, &to_tier)?;

    // Trial windows come from the resolved tier settings.
    let tier_row = TierConfigRepository::get(&pool).await?;
    let (tier_stack, _source) = section_stack(
        TierConfig::database_provider(&tier_row),
        crate::config_providers::TIER_KEYS,
    )?;
    let tier_config = TierConfig::resolve(&tier_stack, Some(&tier_row));

    let user = UserRepository::admin_set_membership_tier(
        &pool,
        user_id,
        &to_tier,
        admin.0.sub,
        tier_config.early_adopter_trial_days,
        tier_config.standard_trial_days,
    )
    .await?;

    // Moving TO lifetime mirrors grant_lifetime_membership: mint the $0 invoice
    // subscription so the member keeps receiving invoices.
    // the $0 price id comes from the tier settings resolved above
    // (freshly read from the DB), not from env.
    if plan.create_lifetime_invoice {
        if let Some(free_price_id) = tier_config.free_price_id.clone() {
            let customer_id = match user.stripe_customer_id.clone() {
                Some(id) => id,
                None => {
                    let id = stripe
                        .create_customer(&user.email, user.id)
                        .await
                        .map_err(stripe_err)?;
                    UserRepository::update_stripe_customer_id(pool.get_ref(), user.id, &id).await?;
                    id
                }
            };
            stripe
                .create_free_subscription(&customer_id, &free_price_id)
                .await
                .map_err(stripe_err)?;
        }
    }

    // Any real tier change flips has_member_access inputs, so cut existing
    // sessions (next request remints fresh claims) and nudge open tabs.
    let sessions_revoked = if plan.revoke_sessions {
        revoke_user_sessions(pool.get_ref(), user_id).await?
    } else {
        false
    };
    announce_claims_changed(bus.as_ref(), user_id);

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::AdminTierChanged)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_resource("user", user_id)
            .with_metadata(serde_json::json!({
                "from_tier": from_tier.as_str(),
                "to_tier": to_tier.as_str(),
                "target_email": user.email,
                "sessions_revoked": sessions_revoked,
            })),
    )
    .await?;

    Ok(success(UserResponse::from(user), request_id))
}

// =============================================================================
// Email Configuration
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct UpdateEmailConfigRequest {
    pub enabled: Option<bool>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<i32>,
    pub smtp_tls: Option<String>,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub from_email: Option<String>,
    pub from_name: Option<String>,
    pub admin_notification_emails: Option<String>,
    // inbound IMAP settings.
    pub imap_host: Option<String>,
    pub imap_port: Option<i32>,
    pub imap_username: Option<String>,
    pub imap_mailbox: Option<String>,
    pub imap_enabled: Option<bool>,
    pub imap_password: Option<String>,
}

/// Render an [`SmtpTls`](crate::config::SmtpTls) as its wire string.
fn smtp_tls_str(tls: &crate::config::SmtpTls) -> String {
    match tls {
        crate::config::SmtpTls::Implicit => "implicit".to_string(),
        crate::config::SmtpTls::Starttls => "starttls".to_string(),
    }
}

// SPEC-10.11.1: the SMTP password never leaves the server, only a boolean.
/// Build the API response from a resolved [`EmailConfig`].: the SMTP
/// password is write-only, so the response carries only the boolean
/// `has_smtp_password`; the plaintext (and any masked/last-4 form of it) never
/// leaves the server. The client renders a fixed-length mask from the flag.
fn email_config_response(
    resolved: crate::config::EmailConfig,
    source: &'static str,
    secrets_provider: crate::config::SecretsProvider,
    has_imap_password: bool,
    updated_at: chrono::DateTime<chrono::Utc>,
    updated_by: Option<uuid::Uuid>,
) -> crate::models::email::EmailConfigResponse {
    crate::models::email::EmailConfigResponse {
        secrets_storage: secrets_provider.as_str(),
        smtp_password_editable: secrets_provider.is_writable(),
        enabled: resolved.enabled,
        smtp_host: resolved.smtp_host,
        smtp_port: resolved.smtp_port as i32,
        smtp_tls: smtp_tls_str(&resolved.smtp_tls),
        smtp_username: resolved.smtp_username,
        has_smtp_password: !resolved.smtp_password.is_empty(),
        from_email: resolved.from_email,
        from_name: resolved.from_name,
        admin_notification_emails: resolved.admin_notification_emails,
        source,
        imap_host: resolved.imap_host,
        imap_port: resolved.imap_port as i32,
        imap_username: resolved.imap_username,
        imap_mailbox: resolved.imap_mailbox,
        imap_enabled: resolved.imap_enabled,
        has_imap_password,
        imap_password_editable: secrets_provider.is_writable(),
        updated_at: Some(updated_at),
        updated_by,
    }
}

// SPEC-10.11.1: resolved email config, secrets from the declared provider.
/// GET /v1/admin/email
pub async fn get_email_config(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    app_key_set: web::Data<EncryptionKeySet>,
) -> Result<HttpResponse, AppError> {
    use crate::config::EmailConfig;
    use crate::repositories::EmailConfigRepository;

    let request_id = get_request_id(&req);

    let row = EmailConfigRepository::get(&pool).await?;
    let (stack, source) = section_stack(
        EmailConfig::database_provider(&row),
        crate::config_providers::EMAIL_KEYS,
    )?;
    // the non-secret settings come from the row (or the env
    // defaults); the password comes from the declared provider alone, so the page
    // can never claim a password the running service does not use.
    let smtp_password = crate::secrets::read_secret(
        &pool,
        &config,
        &app_key_set,
        crate::config::GovernedSecret::SmtpPassword,
    )
    .await?;
    let resolved = EmailConfig::resolve(&stack, smtp_password, config.is_production());

    let has_imap_password = crate::secrets::read_secret(
        &pool,
        &config,
        &app_key_set,
        crate::config::GovernedSecret::SupportImapPassword,
    )
    .await?
    .is_some();

    Ok(success(
        email_config_response(
            resolved,
            source,
            config.secrets_provider,
            has_imap_password,
            row.updated_at,
            row.updated_by,
        ),
        request_id,
    ))
}

// SPEC-10.11.2, SPEC-10.11.3, SPEC-10.11.4, SPEC-10.11.5, SPEC-10.11.7: plain admin so mail can be repaired.
/// PUT /v1/admin/email
pub async fn update_email_config(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    app_key_set: web::Data<EncryptionKeySet>,
    email_service: web::Data<Arc<EmailService>>,
    body: web::Json<UpdateEmailConfigRequest>,
) -> Result<HttpResponse, AppError> {
    use crate::config::EmailConfig;
    use crate::models::stripe::encrypt_secret;
    use crate::repositories::EmailConfigRepository;

    let request_id = get_request_id(&req);

    // refuse a production attempt to disable email BEFORE the
    // repository write, not after; the previous order let the disabled
    // row land on disk even when the request was about to be rejected.
    // (The post-write check still runs so a stack-resolved flip is caught
    // too.) Narrow pre-check: only an explicit `enabled: false` in the
    // body triggers the refusal here, mirroring the semantics of
    // `refuse_disabled_email_in_production`.
    if let Some(false) = body.enabled {
        refuse_disabled_email_in_production(config.is_production(), false)?;
    }

    // Validate the enumerated / bounded fields when provided.
    if let Some(tls) = body.smtp_tls.as_deref().filter(|s| !s.is_empty()) {
        if tls != "implicit" && tls != "starttls" {
            return Err(AppError::validation(
                "smtp_tls",
                "Must be 'implicit' or 'starttls'",
            ));
        }
    }
    if let Some(port) = body.smtp_port {
        if !(1..=65535).contains(&port) {
            return Err(AppError::validation(
                "smtp_port",
                "Must be between 1 and 65535",
            ));
        }
    }

    // Empty string == "no change" (COALESCE), matching the Stripe/tier handlers.
    let nonempty = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let smtp_host = nonempty(&body.smtp_host);
    let smtp_tls = nonempty(&body.smtp_tls);
    let smtp_username = nonempty(&body.smtp_username);
    let from_email = nonempty(&body.from_email);
    let from_name = nonempty(&body.from_name);
    let admin_notification_emails = nonempty(&body.admin_notification_emails);

    // the SMTP password is written to the ONE declared provider.
    let provider = config.secrets_provider;
    let smtp_password_plain = body.smtp_password.as_deref().filter(|s| !s.is_empty());
    if smtp_password_plain.is_some() && !provider.is_writable() {
        return Err(crate::secrets::read_only_provider_error(
            crate::config::GovernedSecret::SmtpPassword,
        ));
    }
    // the IMAP password follows the same governed-provider rules.
    let imap_password_plain = body.imap_password.as_deref().filter(|s| !s.is_empty());
    if imap_password_plain.is_some() && !provider.is_writable() {
        return Err(crate::secrets::read_only_provider_error(
            crate::config::GovernedSecret::SupportImapPassword,
        ));
    }
    if let Some(port) = body.imap_port {
        if !(1..=65535).contains(&port) {
            return Err(AppError::validation(
                "imap_port",
                "Must be between 1 and 65535",
            ));
        }
    }
    // SPEC-10.11.4: the production check must refuse BEFORE any write so a
    // save that fails the invariant leaves the stored row and the live
    // `EmailService` exactly as they were. The previous call site ran after
    // every DB and secret write, so a refusal left the SMTP changes
    // committed and only the hot-reload skipped. `body.enabled` is
    // `Option<bool>` (None = keep current), so the preflight only fires on
    // an explicit disable; the stricter post-resolve check below still
    // catches an environment flip that would land the live config disabled.
    if let Some(false) = body.enabled {
        refuse_disabled_email_in_production(config.is_production(), false)?;
    }
    // The ciphertext columns are written ONLY when the database IS the declared
    // provider; in `infisical` mode the row's secret columns are left untouched.
    let (pw_enc, pw_nonce, key_version) = match (smtp_password_plain, provider) {
        (Some(pw), crate::config::SecretsProvider::Database) => {
            let (ct, nonce, ver) = encrypt_secret(&app_key_set, pw)?;
            (Some(ct), Some(nonce), ver)
        }
        _ => (None, None, app_key_set.current_version),
    };
    // SPEC-10.11.4: both Infisical write-throughs run FIRST. A refused SMTP
    // or IMAP secret must abort the save before any email-config row is
    // touched. Before the IMAP write moved up, it ran after
    // `EmailConfigRepository::update`, so an Infisical reject on the IMAP
    // password left the SMTP columns updated and only the IMAP side rolled
    // back by failure.
    if let (Some(pw), crate::config::SecretsProvider::Infisical) = (smtp_password_plain, provider) {
        crate::secrets::write_secret(
            &pool,
            &config,
            &app_key_set,
            provider,
            crate::config::GovernedSecret::SmtpPassword,
            pw,
            Some(admin.0.sub),
        )
        .await?;
    }
    if let (Some(pw), crate::config::SecretsProvider::Infisical) = (imap_password_plain, provider) {
        crate::secrets::write_secret(
            &pool,
            &config,
            &app_key_set,
            provider,
            crate::config::GovernedSecret::SupportImapPassword,
            pw,
            Some(admin.0.sub),
        )
        .await?;
    }

    EmailConfigRepository::update(
        &pool,
        body.enabled,
        smtp_host,
        body.smtp_port,
        smtp_tls,
        smtp_username,
        pw_enc,
        pw_nonce,
        key_version,
        from_email,
        from_name,
        admin_notification_emails,
        admin.0.sub,
    )
    .await?;

    // IMAP password ciphertext to the DB (database-provider mode only). The
    // Infisical write-through has already run above, so this branch is the
    // only remaining per-request IMAP secret write.
    if let (Some(pw), crate::config::SecretsProvider::Database) = (imap_password_plain, provider) {
        let (ct, nonce, ver) = encrypt_secret(&app_key_set, pw)?;
        EmailConfigRepository::update_imap_password(&pool, &ct, &nonce, ver, admin.0.sub).await?;
    }
    EmailConfigRepository::update_imap_settings(
        &pool,
        nonempty(&body.imap_host),
        body.imap_port,
        nonempty(&body.imap_username),
        nonempty(&body.imap_mailbox),
        body.imap_enabled,
        admin.0.sub,
    )
    .await?;
    let updated = EmailConfigRepository::get(&pool).await?;

    // The password just written is the live one; otherwise re-read the declared
    // provider so the hot reload uses exactly what the next boot will.
    let resolved_password = match smtp_password_plain {
        Some(pw) => Some(pw.to_string()),
        None => {
            crate::secrets::read_secret(
                &pool,
                &config,
                &app_key_set,
                crate::config::GovernedSecret::SmtpPassword,
            )
            .await?
        }
    };
    let (stack, _source) = section_stack(
        EmailConfig::database_provider(&updated),
        crate::config_providers::EMAIL_KEYS,
    )?;
    let resolved = EmailConfig::resolve(&stack, resolved_password, config.is_production());

    refuse_disabled_email_in_production(config.is_production(), resolved.enabled)?;

    // Hot-reload the live EmailService so subsequent sends use the new transport.
    email_service.reload(resolved.clone())?;
    tracing::info!("Email config updated and hot-reloaded");

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::AdminEmailConfigUpdated)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_metadata(serde_json::json!({
                "setting": "email_config",
                "enabled": body.enabled,
                "smtp_host": body.smtp_host,
                "smtp_port": body.smtp_port,
                "smtp_tls": body.smtp_tls,
                "smtp_username": body.smtp_username,
                // Never log the password itself; record only that it changed,
                // and which provider it was written to. Writing to
                // Infisical loses the row's updated_by attribution, so this
                // entry is the in-app trail for that mode. The metadata key
                // stays `secret_store`: audit rows already on disk carry it.
                "password_changed": smtp_password_plain.is_some(),
                "secret": smtp_password_plain.map(|_| "SMTP_PASSWORD"),
                "secret_store": smtp_password_plain.map(|_| provider.as_str()),
                "from_email": body.from_email,
                "from_name": body.from_name,
            })),
    )
    .await?;

    let has_imap_password = match imap_password_plain {
        Some(_) => true,
        None => crate::secrets::read_secret(
            &pool,
            &config,
            &app_key_set,
            crate::config::GovernedSecret::SupportImapPassword,
        )
        .await?
        .is_some(),
    };

    Ok(success(
        email_config_response(
            resolved,
            "database",
            provider,
            has_imap_password,
            updated.updated_at,
            updated.updated_by,
        ),
        request_id,
    ))
}

// SPEC-10.11.8, SPEC-10.11.9: per-admin rate limit; a failing SMTP target is a 200 with ok false.
/// POST /v1/admin/email/test
///
/// verify the *currently saved* SMTP settings by opening a real
/// connection, negotiating TLS, and authenticating, without sending any mail.
/// Reports the specific stage that failed (connect / tls / auth) so an admin can
/// tell a bad host from bad TLS from a rejected password. Motivated by:
/// a rotated password silently broke delivery, and only an auth-stage probe
/// would have named it.
///
/// Rate limited per admin (`RateLimitConfig::SMTP_TEST`) so the button cannot be
/// used to hammer the configured relay. Always returns 200 with an
/// `{ ok, stage, message }` body: a failing SMTP target is a diagnostic result,
/// not an API error. Only the rate-limit trip (429) surfaces as an error.
pub async fn test_email_config(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    app_key_set: web::Data<EncryptionKeySet>,
) -> Result<HttpResponse, AppError> {
    use crate::config::EmailConfig;
    use crate::repositories::EmailConfigRepository;

    let request_id = get_request_id(&req);

    // Keyed by the admin's user id (bare UUID, matching KeyKind::UserId so the
    // admin rate-limit view can resolve it) rather than by IP, so the cap is
    // per-operator and not shared across admins behind one NAT.
    check_rate_limit(&pool, &admin.0.sub.to_string(), &RateLimitConfig::SMTP_TEST).await?;

    // Test the saved config (not any unsaved form values): the point is to
    // verify the credential email actually sends with. The web UI tells the
    // admin to save before testing.
    let row = EmailConfigRepository::get(&pool).await?;
    let smtp_password = crate::secrets::read_secret(
        &pool,
        &config,
        &app_key_set,
        crate::config::GovernedSecret::SmtpPassword,
    )
    .await?;
    let (stack, _source) = section_stack(
        EmailConfig::database_provider(&row),
        crate::config_providers::EMAIL_KEYS,
    )?;
    let resolved = EmailConfig::resolve(&stack, smtp_password, config.is_production());

    let outcome = EmailService::test_connection(&resolved).await;

    let (ok, stage, message) = match &outcome {
        Ok(()) => (
            true,
            "ok",
            "SMTP connection and authentication succeeded.".to_string(),
        ),
        Err(e) => (false, e.stage.as_str(), e.message.clone()),
    };

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::AdminEmailConnectionTested)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_metadata(serde_json::json!({
                "smtp_host": resolved.smtp_host,
                "smtp_port": resolved.smtp_port,
                "smtp_tls": resolved.smtp_tls.as_str(),
                "ok": ok,
                "stage": stage,
            })),
    )
    .await?;

    Ok(success(
        serde_json::json!({ "ok": ok, "stage": stage, "message": message }),
        request_id,
    ))
}

// SPEC-10.11.11: failure text reaches the admin as a 200, not a 5xx.
/// shape a test-send outcome into the `{ ok, message }` body. The
/// generic `Internal error: ` wrapper is stripped so the banner leads with the
/// relay's own reason. Pure, so the failure path (200 carrying the relay text,
/// never a 5xx) is unit-testable without a relay or a database.
fn test_send_outcome(outcome: &Result<(), AppError>) -> (bool, String) {
    match outcome {
        Ok(()) => (
            true,
            "Test message sent to your address. Check your inbox.".to_string(),
        ),
        Err(e) => {
            let text = e.to_string();
            (
                false,
                text.strip_prefix("Internal error: ")
                    .unwrap_or(&text)
                    .to_string(),
            )
        }
    }
}

// SPEC-10.11.10, SPEC-10.11.11, SPEC-10.11.12: sends only to the caller's own address.
/// POST /v1/admin/email/test-send
///
/// send a real test message through the *saved* SMTP settings so an
/// admin can prove end-to-end delivery, not just that the relay authenticates
/// (which is all `test_email_config` proves: a relay can accept AUTH and still
/// refuse or drop mail).
///
/// The recipient is the signed-in admin's own address from the verified claims.
/// There is deliberately no request body and no recipient parameter, so the
/// endpoint cannot be pointed at a third party and turned into a relay for
/// arbitrary mail.
///
/// Shares `RateLimitConfig::SMTP_TEST` with the connection probe (both hammer
/// the same relay). Always returns 200 with `{ ok, message }`: a 5xx would be
/// collapsed to a generic line by `ApiError::user_message`, hiding
/// the one thing the admin clicked the button to see. The failure is still
/// loud: it is logged at `error`, `ok: false` is not a value a successful send
/// can produce, and the page renders a red banner.
pub async fn send_test_email_message(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    app_key_set: web::Data<EncryptionKeySet>,
    email_service: web::Data<Arc<EmailService>>,
) -> Result<HttpResponse, AppError> {
    use crate::config::EmailConfig;
    use crate::repositories::EmailConfigRepository;

    let request_id = get_request_id(&req);

    check_rate_limit(&pool, &admin.0.sub.to_string(), &RateLimitConfig::SMTP_TEST).await?;

    // Send with the SAVED config, not unsaved form values: the point is to
    // prove the settings email actually sends with. Hot-reloaded into the live
    // service so the transport matches what was persisted.
    let row = EmailConfigRepository::get(&pool).await?;
    let smtp_password = crate::secrets::read_secret(
        &pool,
        &config,
        &app_key_set,
        crate::config::GovernedSecret::SmtpPassword,
    )
    .await?;
    let (stack, _source) = section_stack(
        EmailConfig::database_provider(&row),
        crate::config_providers::EMAIL_KEYS,
    )?;
    let resolved = EmailConfig::resolve(&stack, smtp_password, config.is_production());

    // A transport that will not even build is the same class of news as a relay
    // that refuses the message, so it reports through the same banner instead
    // of a 5xx the admin would only see as "an unexpected error occurred".
    let outcome = match email_service.reload(resolved.clone()) {
        Ok(()) => email_service.send_test_message(&admin.0.email).await,
        Err(e) => Err(e),
    };
    let (ok, message) = test_send_outcome(&outcome);

    if let Err(e) = &outcome {
        tracing::error!(error = %e, smtp_host = %resolved.smtp_host, "Admin test email failed to send");
    }

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::AdminTestEmailSent)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            // never the recipient address, only the relay facts.
            .with_metadata(serde_json::json!({
                "smtp_host": resolved.smtp_host,
                "smtp_port": resolved.smtp_port,
                "smtp_tls": resolved.smtp_tls.as_str(),
                "ok": ok,
            })),
    )
    .await?;

    Ok(success(
        serde_json::json!({ "ok": ok, "message": message }),
        request_id,
    ))
}

// =============================================================================
// Tier Configuration
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct UpdateTierConfigRequest {
    pub lifetime_slots: Option<i64>,
    pub early_adopter_slots: Option<i64>,
    pub early_adopter_trial_days: Option<i64>,
    pub standard_trial_days: Option<i64>,
    pub free_price_id: Option<String>,
    pub early_adopter_price_id: Option<String>,
    pub standard_price_id: Option<String>,
    pub lifetime_product_id: Option<String>,
    pub early_adopter_product_id: Option<String>,
    pub standard_product_id: Option<String>,
    /// publish switch for the public `/pricing` page.
    pub pricing_enabled: Option<bool>,
    /// per-tier visibility on the public `/pricing` page.
    pub lifetime_visible: Option<bool>,
    pub early_adopter_visible: Option<bool>,
    pub standard_visible: Option<bool>,
    /// enable switch for the organizations and teams feature.
    pub orgs_enabled: Option<bool>,
}

// SPEC-10.12.6: the stored product is derived from the price so the two cannot disagree.
/// resolve a mapped price id to the Stripe product bunyip stores for
/// webhook tier classification (`resolve_tier_for_product`). `prices` is the
/// app-tagged price list. A price that is not in the list (unknown id, or a
/// product not tagged for this app) or that is archived is refused, naming the
/// tier and the reason, rather than storing a mapping that resolves to no tier
/// when a `customer.subscription.*` event arrives. Deriving the product from the
/// price is what keeps the checkout price and the webhook classification from
/// disagreeing: there is one entered value per tier, the price.
fn derive_product_for_price(
    tier_label: &str,
    price_id: &str,
    prices: &[StripePriceResponse],
    app_tag: &str,
) -> Result<String, AppError> {
    match prices.iter().find(|p| p.id == price_id) {
        Some(p) if p.active => Ok(p.product_id.clone()),
        Some(_) => Err(AppError::validation(
            "price_id",
            format!("{tier_label}: {price_id} is archived in Stripe. Map an active price."),
        )),
        None => Err(AppError::validation(
            "price_id",
            format!(
                "{tier_label}: {price_id} is not visible under app tag `{app_tag}`. \
                 Check the id, or set that product's app_tag metadata in Stripe."
            ),
        )),
    }
}

// SPEC-10.11.6: shared with the settings archive import.
/// refuse to disable email in production, even via the database.
///
/// A production deployment with email off cannot send a password reset, a
/// verification or an admin notification, and the failure is silent: the user
/// simply never receives the message. The refusal lives here rather than inline
/// in the handler because a settings archive can write the same column
/// , and a restore that bypassed the check would be a second way in.
pub(crate) fn refuse_disabled_email_in_production(
    is_production: bool,
    enabled: bool,
) -> Result<(), AppError> {
    if is_production && !enabled {
        return Err(AppError::validation(
            "enabled",
            "Email cannot be disabled in a production deployment",
        ));
    }
    Ok(())
}

// SPEC-10.12.5: every offending tier is named in one message.
/// "Show this tier on the pricing page" only means something for a
/// tier that has a price mapped. `pricing::resolve` builds the public payload
/// from the three price ids and drops any tier whose id is empty, so a visible
/// tier with no price was silently omitted from `/pricing` while the save
/// reported success. `tiers` is `(display name, visible, has a price)` for each
/// tier, already resolved to the values the row will hold. Every offending tier
/// is named in one message rather than stopping at the first, so an admin who
/// left two of them unmapped fixes both in one pass.
pub(crate) fn visible_without_price_error(tiers: &[(&str, bool, bool)]) -> Option<AppError> {
    let offenders: Vec<&str> = tiers
        .iter()
        .filter(|(_, visible, has_price)| *visible && !*has_price)
        .map(|(label, _, _)| *label)
        .collect();
    let (names, is, has) = match offenders.as_slice() {
        [] => return None,
        [one] => ((*one).to_string(), "is", "has"),
        [rest @ .., last] => (format!("{} and {last}", rest.join(", ")), "are", "have"),
    };
    Some(AppError::validation(
        "tier_visible",
        format!(
            "{names} {is} set to show on the pricing page but {has} no price selected. \
             Select a Stripe price for each named tier (a free or lifetime tier uses a \
             $0.00 price), or untick \"Show this tier on the pricing page\"."
        ),
    ))
}

// SPEC-10.12.2: resolved tier config with slot usage.
/// GET /v1/admin/tier-config
pub async fn get_tier_config(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
) -> Result<HttpResponse, AppError> {
    use crate::config::TierConfig;
    use crate::models::tier::{TierConfigResponse, TierConfigWithPricing};
    use crate::repositories::TierConfigRepository;

    let request_id = get_request_id(&req);

    let row = TierConfigRepository::get(&pool).await?;
    let (stack, source) = section_stack(
        TierConfig::database_provider(&row),
        crate::config_providers::TIER_KEYS,
    )?;
    let resolved = TierConfig::resolve(&stack, Some(&row));

    let (lifetime_used, early_adopter_used) =
        UserRepository::count_tier_assignments(pool.get_ref()).await?;

    Ok(success(
        TierConfigWithPricing {
            pricing_enabled: resolved.pricing_enabled,
            lifetime_visible: resolved.lifetime_visible,
            early_adopter_visible: resolved.early_adopter_visible,
            standard_visible: resolved.standard_visible,
            orgs_enabled: resolved.orgs_enabled,
            config: TierConfigResponse {
                lifetime_slots: resolved.lifetime_slots,
                early_adopter_slots: resolved.early_adopter_slots,
                early_adopter_trial_days: resolved.early_adopter_trial_days,
                standard_trial_days: resolved.standard_trial_days,
                free_price_id: resolved.free_price_id,
                early_adopter_price_id: resolved.early_adopter_price_id,
                standard_price_id: resolved.standard_price_id,
                lifetime_product_id: resolved.lifetime_product_id,
                early_adopter_product_id: resolved.early_adopter_product_id,
                standard_product_id: resolved.standard_product_id,
                source,
                lifetime_slots_used: lifetime_used,
                early_adopter_slots_used: early_adopter_used,
                updated_at: row.updated_at,
                updated_by: row.updated_by,
            },
        },
        request_id,
    ))
}

// SPEC-10.12.3, SPEC-10.12.4, SPEC-10.12.5, SPEC-10.12.6, SPEC-10.12.7: three-state prices, derived products.
/// PUT /v1/admin/tier-config
pub async fn update_tier_config(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    auth_service: web::Data<Arc<AuthService>>,
    stripe: web::Data<Arc<StripeService>>,
    pricing_cache: web::Data<Arc<crate::handlers::PricingCache>>,
    body: web::Json<UpdateTierConfigRequest>,
) -> Result<HttpResponse, AppError> {
    use crate::config::TierConfig;
    use crate::models::tier::{TierConfigResponse, TierConfigWithPricing};
    use crate::repositories::TierConfigRepository;

    let request_id = get_request_id(&req);

    // Validate: all provided values must be positive
    if let Some(v) = body.lifetime_slots {
        if v < 0 {
            return Err(AppError::validation(
                "lifetime_slots",
                "Must be non-negative",
            ));
        }
    }
    if let Some(v) = body.early_adopter_slots {
        if v < 0 {
            return Err(AppError::validation(
                "early_adopter_slots",
                "Must be non-negative",
            ));
        }
    }
    if let Some(v) = body.early_adopter_trial_days {
        if v < 0 {
            return Err(AppError::validation(
                "early_adopter_trial_days",
                "Must be non-negative",
            ));
        }
    }
    if let Some(v) = body.standard_trial_days {
        if v < 0 {
            return Err(AppError::validation(
                "standard_trial_days",
                "Must be non-negative",
            ));
        }
    }

    // the catalog form sends a price per tier and no
    // product id. Each price is three-state: omitted keeps the stored mapping; an
    // explicit empty string CLEARS it (and its derived product); a non-empty id
    // sets it, and the product bunyip stores for webhook classification is derived
    // from that price so the two halves cannot disagree. Stripe is consulted only
    // when at least one price is actually being set.
    enum PriceOp<'a> {
        Keep,
        Clear,
        Set(&'a str),
    }
    fn price_op(o: &Option<String>) -> PriceOp<'_> {
        match o.as_deref().map(str::trim) {
            None => PriceOp::Keep,
            Some("") => PriceOp::Clear,
            Some(id) => PriceOp::Set(id),
        }
    }
    let ops = [
        // Free and lifetime share the $0 price, and the webhook classifies that
        // product as lifetime, so `free_price_id` derives `lifetime_product_id`.
        ("Free / lifetime", price_op(&body.free_price_id)),
        ("Early adopter", price_op(&body.early_adopter_price_id)),
        ("Standard", price_op(&body.standard_price_id)),
    ];
    // refuse a mapping that shows a tier on the public page with no
    // price. Either half can be omitted from a request, so a tier is judged on
    // its EFFECTIVE values (this request merged onto the stored row), and only a
    // tier this request actually touches is judged at all: the slots and trials
    // form sends neither half, so it is validated on what it submitted, exactly
    // as the numeric fields above are. Checked before Stripe is consulted, so a
    // rejected save costs no API call.
    let submitted_visible = [
        body.lifetime_visible,
        body.early_adopter_visible,
        body.standard_visible,
    ];
    let touched = |i: usize| !matches!(ops[i].1, PriceOp::Keep) || submitted_visible[i].is_some();
    if (0..3).any(touched) {
        let stored = TierConfigRepository::get(&pool).await?;
        let stored_price = [
            &stored.free_price_id,
            &stored.early_adopter_price_id,
            &stored.standard_price_id,
        ];
        let stored_visible = [
            stored.lifetime_visible,
            stored.early_adopter_visible,
            stored.standard_visible,
        ];
        let has_price = |op: &PriceOp, current: &Option<String>| match op {
            PriceOp::Set(_) => true,
            PriceOp::Clear => false,
            PriceOp::Keep => current
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty()),
        };
        let pairs: Vec<(&str, bool, bool)> = (0..3)
            .filter(|&i| touched(i))
            .map(|i| {
                (
                    ops[i].0,
                    submitted_visible[i].unwrap_or(stored_visible[i]),
                    has_price(&ops[i].1, stored_price[i]),
                )
            })
            .collect();
        if let Some(e) = visible_without_price_error(&pairs) {
            return Err(e);
        }
    }

    let need_stripe = ops.iter().any(|(_, op)| matches!(op, PriceOp::Set(_)));
    let prices = if need_stripe {
        Some(stripe.list_prices(None).await.map_err(stripe_err)?)
    } else {
        None
    };
    let app_tag = stripe.app_tag();
    // The value passed to the repo for a price column: `None` keeps, `Some("")`
    // clears (NULL), `Some(id)` sets.
    let price_val = |op: &PriceOp| -> Option<String> {
        match op {
            PriceOp::Keep => None,
            PriceOp::Clear => Some(String::new()),
            PriceOp::Set(id) => Some(id.to_string()),
        }
    };
    // The derived product for a tier: set -> derive from Stripe; clear -> clear it
    // too (an unmapped tier has no product); keep -> whatever the caller passed
    // (the catalog form sends none, so it stays None and the row is kept).
    let derive_product = |label: &str,
                          op: &PriceOp,
                          fallback: &Option<String>|
     -> Result<Option<String>, AppError> {
        match op {
            PriceOp::Set(id) => {
                let prices = prices.as_ref().expect("prices fetched when a price is set");
                Ok(Some(derive_product_for_price(label, id, prices, &app_tag)?))
            }
            PriceOp::Clear => Ok(Some(String::new())),
            PriceOp::Keep => Ok(fallback.clone()),
        }
    };
    let lifetime_product_id = derive_product(ops[0].0, &ops[0].1, &body.lifetime_product_id)?;
    let early_adopter_product_id =
        derive_product(ops[1].0, &ops[1].1, &body.early_adopter_product_id)?;
    let standard_product_id = derive_product(ops[2].0, &ops[2].1, &body.standard_product_id)?;

    let row = TierConfigRepository::update(
        &pool,
        body.lifetime_slots,
        body.early_adopter_slots,
        body.early_adopter_trial_days,
        body.standard_trial_days,
        price_val(&ops[0].1),
        price_val(&ops[1].1),
        price_val(&ops[2].1),
        lifetime_product_id.clone(),
        early_adopter_product_id.clone(),
        standard_product_id.clone(),
        body.pricing_enabled,
        body.lifetime_visible,
        body.early_adopter_visible,
        body.standard_visible,
        body.orgs_enabled,
        admin.0.sub,
    )
    .await?;

    // Hot-reload the AuthService with the new tier config
    let (stack, _source) = section_stack(
        TierConfig::database_provider(&row),
        crate::config_providers::TIER_KEYS,
    )?;
    let resolved = TierConfig::resolve(&stack, Some(&row));
    auth_service.reload_tier_config(resolved.clone());
    // the public /pricing payload is derived from exactly this row
    // plus the Stripe price it maps to, so a save must not wait out the TTL.
    pricing_cache.invalidate();
    tracing::info!(?resolved, "Tier config updated and hot-reloaded");

    let (lifetime_used, early_adopter_used) =
        UserRepository::count_tier_assignments(pool.get_ref()).await?;

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::AdminTierConfigUpdated)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_metadata(serde_json::json!({
                "setting": "tier_config",
                "lifetime_slots": body.lifetime_slots,
                "early_adopter_slots": body.early_adopter_slots,
                "early_adopter_trial_days": body.early_adopter_trial_days,
                "standard_trial_days": body.standard_trial_days,
                "free_price_id": body.free_price_id,
                "early_adopter_price_id": body.early_adopter_price_id,
                "standard_price_id": body.standard_price_id,
                // product ids are derived from the mapped prices, so
                // the audit records the derived values actually written.
                "lifetime_product_id": lifetime_product_id,
                "early_adopter_product_id": early_adopter_product_id,
                "standard_product_id": standard_product_id,
                "pricing_enabled": body.pricing_enabled,
                "lifetime_visible": body.lifetime_visible,
                "early_adopter_visible": body.early_adopter_visible,
                "standard_visible": body.standard_visible,
                "orgs_enabled": body.orgs_enabled,
            })),
    )
    .await?;

    Ok(success(
        TierConfigWithPricing {
            pricing_enabled: resolved.pricing_enabled,
            lifetime_visible: resolved.lifetime_visible,
            early_adopter_visible: resolved.early_adopter_visible,
            standard_visible: resolved.standard_visible,
            orgs_enabled: resolved.orgs_enabled,
            config: TierConfigResponse {
                lifetime_slots: resolved.lifetime_slots,
                early_adopter_slots: resolved.early_adopter_slots,
                early_adopter_trial_days: resolved.early_adopter_trial_days,
                standard_trial_days: resolved.standard_trial_days,
                free_price_id: resolved.free_price_id,
                early_adopter_price_id: resolved.early_adopter_price_id,
                standard_price_id: resolved.standard_price_id,
                lifetime_product_id: resolved.lifetime_product_id,
                early_adopter_product_id: resolved.early_adopter_product_id,
                standard_product_id: resolved.standard_product_id,
                source: "database",
                lifetime_slots_used: lifetime_used,
                early_adopter_slots_used: early_adopter_used,
                updated_at: row.updated_at,
                updated_by: row.updated_by,
            },
        },
        request_id,
    ))
}

// =============================================================================
// Combined tier-settings write
// =============================================================================

/// Body for the atomic tier-settings write. Six fields: the five that
/// belong to `tier_config` (slots, trials, orgs) plus the checkout trial
/// on `stripe_config`. Every field is required; the shape mirrors the
/// admin form so an empty submission is a form defect, not a partial
/// update.
#[derive(Debug, Deserialize)]
pub struct UpdateTierSettingsRequest {
    pub lifetime_slots: i64,
    pub early_adopter_slots: i64,
    pub early_adopter_trial_days: i64,
    pub standard_trial_days: i64,
    pub orgs_enabled: bool,
    pub trial_period_days: i32,
}

// SPEC-10.12.8, SPEC-10.12.9, SPEC-10.12.10: slots, trials and checkout trial in one transaction.
/// PUT /v1/admin/tier-settings
///
/// The two writes the admin's "Tiers & Slots" form used to make in
/// sequence (tier_config slots/trials/orgs + stripe_config trial) here
/// commit in one database transaction, so a failure on either side
/// rolls the whole save back. The admin never sees a state where the
/// slot count moved and the trial length did not.
pub async fn update_tier_settings(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    app_key_set: web::Data<EncryptionKeySet>,
    auth_service: web::Data<Arc<AuthService>>,
    stripe_service: web::Data<Arc<StripeService>>,
    pricing_cache: web::Data<Arc<crate::handlers::PricingCache>>,
    body: web::Json<UpdateTierSettingsRequest>,
) -> Result<HttpResponse, AppError> {
    use crate::config::TierConfig;
    use crate::models::stripe::StripeConfig;
    use crate::models::tier::{TierConfigResponse, TierConfigRow, TierConfigWithPricing};

    let request_id = get_request_id(&req);

    // Validate ranges up front so an error means neither side wrote.
    if body.lifetime_slots < 0 {
        return Err(AppError::validation(
            "lifetime_slots",
            "Must be non-negative",
        ));
    }
    if body.early_adopter_slots < 0 {
        return Err(AppError::validation(
            "early_adopter_slots",
            "Must be non-negative",
        ));
    }
    if body.early_adopter_trial_days < 0 {
        return Err(AppError::validation(
            "early_adopter_trial_days",
            "Must be non-negative",
        ));
    }
    if body.standard_trial_days < 0 {
        return Err(AppError::validation(
            "standard_trial_days",
            "Must be non-negative",
        ));
    }
    if !(0..=365).contains(&body.trial_period_days) {
        return Err(AppError::validation(
            "trial_period_days",
            "Must be between 0 and 365",
        ));
    }

    // Both writes go in one transaction. A failure on either side rolls
    // the whole save back, which is the reason this endpoint exists.
    let mut tx = pool.begin().await?;

    let tier_row: TierConfigRow = sqlx::query_as(
        r#"
        UPDATE tier_config
        SET
            lifetime_slots           = $1,
            early_adopter_slots      = $2,
            early_adopter_trial_days = $3,
            standard_trial_days      = $4,
            orgs_enabled             = $5,
            updated_at               = NOW(),
            updated_by               = $6
        WHERE id = 1
        RETURNING *
        "#,
    )
    .bind(body.lifetime_slots)
    .bind(body.early_adopter_slots)
    .bind(body.early_adopter_trial_days)
    .bind(body.standard_trial_days)
    .bind(body.orgs_enabled)
    .bind(admin.0.sub)
    .fetch_one(&mut *tx)
    .await?;

    let stripe_row: StripeConfig = sqlx::query_as(
        r#"
        UPDATE stripe_config
        SET
            trial_period_days = $1,
            updated_at        = NOW(),
            updated_by        = $2
        WHERE id = 1
        RETURNING *
        "#,
    )
    .bind(body.trial_period_days)
    .bind(admin.0.sub)
    .fetch_one(&mut *tx)
    .await?;

    let audit_log = CreateAuditLog::new(AuditAction::AdminTierConfigUpdated)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_metadata(serde_json::json!({
            "endpoint": "tier-settings",
            "lifetime_slots": body.lifetime_slots,
            "early_adopter_slots": body.early_adopter_slots,
            "early_adopter_trial_days": body.early_adopter_trial_days,
            "standard_trial_days": body.standard_trial_days,
            "orgs_enabled": body.orgs_enabled,
            "trial_period_days": body.trial_period_days,
        }));
    AuditLogRepository::create_in_tx(&mut *tx, audit_log).await?;

    tx.commit().await?;

    // Post-commit cache refreshes: the admin's next request must see
    // the new orgs flag and the pricing page must render the fresh
    // trial length without waiting out its TTL.
    let (stack, _source) = section_stack(
        TierConfig::database_provider(&tier_row),
        crate::config_providers::TIER_KEYS,
    )?;
    let resolved = TierConfig::resolve(&stack, Some(&tier_row));
    auth_service.reload_tier_config(resolved.clone());
    pricing_cache.invalidate();

    // The Tiers & Slots form writes trial_period_days alongside the tier row,
    // and that column is how StripeService decides a new Checkout Session's
    // subscription_data.trial_period_days. Rebuilding the Stripe runtime
    // config from the updated row is what makes the new trial length take
    // effect on the very next checkout, matching the Stripe-settings page.
    let new_stripe_config =
        crate::secrets::stripe_runtime_config(&pool, &config, &app_key_set, &stripe_row).await?;
    stripe_service.reload(new_stripe_config);

    let (lifetime_used, early_adopter_used) =
        UserRepository::count_tier_assignments(pool.get_ref()).await?;

    Ok(success(
        serde_json::json!({
            "tier_config": TierConfigWithPricing {
                pricing_enabled: resolved.pricing_enabled,
                lifetime_visible: resolved.lifetime_visible,
                early_adopter_visible: resolved.early_adopter_visible,
                standard_visible: resolved.standard_visible,
                orgs_enabled: resolved.orgs_enabled,
                config: TierConfigResponse {
                    lifetime_slots: resolved.lifetime_slots,
                    early_adopter_slots: resolved.early_adopter_slots,
                    early_adopter_trial_days: resolved.early_adopter_trial_days,
                    standard_trial_days: resolved.standard_trial_days,
                    free_price_id: resolved.free_price_id,
                    early_adopter_price_id: resolved.early_adopter_price_id,
                    standard_price_id: resolved.standard_price_id,
                    lifetime_product_id: resolved.lifetime_product_id,
                    early_adopter_product_id: resolved.early_adopter_product_id,
                    standard_product_id: resolved.standard_product_id,
                    source: "database",
                    lifetime_slots_used: lifetime_used,
                    early_adopter_slots_used: early_adopter_used,
                    updated_at: tier_row.updated_at,
                    updated_by: tier_row.updated_by,
                },
            },
            "trial_period_days": stripe_row.trial_period_days,
        }),
        request_id,
    ))
}

// =============================================================================
// Auto-ban Configuration
// =============================================================================

#[derive(Debug, Deserialize)]
pub struct UpdateAutoBanConfigRequest {
    pub enabled: Option<bool>,
    pub threshold: Option<i64>,
    pub window_secs: Option<i64>,
    pub ban_duration_secs: Option<i64>,
}

// SPEC-10.13.9: resolved auto-ban config.
/// GET /v1/admin/auto-ban-config
pub async fn get_auto_ban_config(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
) -> Result<HttpResponse, AppError> {
    use crate::config::AutoBanConfig;
    use crate::models::auto_ban::AutoBanConfigResponse;
    use crate::repositories::AutoBanConfigRepository;

    let request_id = get_request_id(&req);

    let row = AutoBanConfigRepository::get(&pool).await?;
    let (stack, source) = section_stack(
        AutoBanConfig::database_provider(&row),
        crate::config_providers::AUTO_BAN_KEYS,
    )?;
    let resolved = AutoBanConfig::resolve(&stack);

    Ok(success(
        AutoBanConfigResponse {
            enabled: resolved.enabled,
            threshold: resolved.threshold as i64,
            window_secs: resolved.window_secs as i64,
            ban_duration_secs: resolved.ban_duration_secs as i64,
            source,
            updated_at: row.updated_at,
            updated_by: row.updated_by,
        },
        request_id,
    ))
}

// SPEC-10.13.10: values of at least 1, hot-reloaded into the running service.
/// PUT /v1/admin/auto-ban-config
pub async fn update_auto_ban_config(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    auto_ban: web::Data<crate::middleware::AutoBanService>,
    body: web::Json<UpdateAutoBanConfigRequest>,
) -> Result<HttpResponse, AppError> {
    use crate::config::AutoBanConfig;
    use crate::models::auto_ban::AutoBanConfigResponse;
    use crate::repositories::AutoBanConfigRepository;

    let request_id = get_request_id(&req);

    // Validate: provided numeric values must be at least 1. A zero threshold /
    // window / duration would either ban on the first request or never expire,
    // both almost certainly operator error.
    if let Some(v) = body.threshold {
        if v < 1 {
            return Err(AppError::validation("threshold", "Must be at least 1"));
        }
    }
    if let Some(v) = body.window_secs {
        if v < 1 {
            return Err(AppError::validation("window_secs", "Must be at least 1"));
        }
    }
    if let Some(v) = body.ban_duration_secs {
        if v < 1 {
            return Err(AppError::validation(
                "ban_duration_secs",
                "Must be at least 1",
            ));
        }
    }

    let row = AutoBanConfigRepository::update(
        &pool,
        body.enabled,
        body.threshold,
        body.window_secs,
        body.ban_duration_secs,
        admin.0.sub,
    )
    .await?;

    // Hot-reload the running AutoBanService so changes apply without a restart.
    let (stack, _source) = section_stack(
        AutoBanConfig::database_provider(&row),
        crate::config_providers::AUTO_BAN_KEYS,
    )?;
    let resolved = AutoBanConfig::resolve(&stack);
    auto_ban.reload(resolved);
    tracing::info!(?resolved, "Auto-ban config updated and hot-reloaded");

    AuditLogRepository::create(
        &pool,
        CreateAuditLog::new(AuditAction::AdminAutoBanConfigUpdated)
            .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
            .with_metadata(serde_json::json!({
                "setting": "auto_ban_config",
                "enabled": body.enabled,
                "threshold": body.threshold,
                "window_secs": body.window_secs,
                "ban_duration_secs": body.ban_duration_secs,
            })),
    )
    .await?;

    Ok(success(
        AutoBanConfigResponse {
            enabled: resolved.enabled,
            threshold: resolved.threshold as i64,
            window_secs: resolved.window_secs as i64,
            ban_duration_secs: resolved.ban_duration_secs as i64,
            source: "database",
            updated_at: row.updated_at,
            updated_by: row.updated_by,
        },
        request_id,
    ))
}

// =============================================================================
// Key Health Checks
// =============================================================================

#[derive(Debug, Serialize)]
pub struct KeyHealthCheck {
    pub status: String,
    pub has_data: bool,
    pub key_version: Option<i16>,
    pub needs_reencrypt: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

// SPEC-10.14.1: healthy means some key in the set reads the value.
/// Evaluate decryptability of an optional (ciphertext, nonce) pair.
///
/// "healthy" means SOME key in the application set reads the value;
/// `needs_reencrypt` is true whenever it is not the current key/version, which
/// is what a row still on a retired key looks like during the consolidation
/// window (the version alone can no longer tell them apart).
fn evaluate_key_health(
    keys: &EncryptionKeySet,
    ciphertext: Option<&[u8]>,
    nonce: Option<&[u8]>,
    key_version: Option<i16>,
) -> KeyHealthCheck {
    match (ciphertext, nonce) {
        (Some(ct), Some(n)) => {
            let version = key_version.unwrap_or(keys.current_version);
            let needs_reencrypt = Some(!keys.is_current(ct, n, version));
            match keys.decrypt(ct, n, version) {
                Ok(_) => KeyHealthCheck {
                    status: "healthy".to_string(),
                    has_data: true,
                    key_version,
                    needs_reencrypt,
                    message: None,
                },
                Err(e) => KeyHealthCheck {
                    status: "unhealthy".to_string(),
                    has_data: true,
                    key_version,
                    needs_reencrypt,
                    message: Some(e.to_string()),
                },
            }
        }
        _ => KeyHealthCheck {
            status: "no_data".to_string(),
            has_data: false,
            key_version: None,
            needs_reencrypt: None,
            message: None,
        },
    }
}

// SPEC-10.14.2: roll-up rules for a multi-value store.
/// Combine several per-column [`KeyHealthCheck`]s into one, the way a
/// singleton config row or a `user_totp` table full of rows reports as a
/// single key-health result.
///
/// - `status` is `unhealthy` if any check is, naming every unhealthy label and
///   its error in `message`; otherwise `healthy` if any check has data;
///   `no_data` only when none does.
/// - `needs_reencrypt` is `Some(true)` if any check needs it, `Some(false)` if
///   some check has data and none needs it, `None` when none has data.
/// - `key_version` is the version of the first value that needs
///   re-encrypting, else the first present value's version, else `None`.
fn combine_key_health(checks: Vec<(String, KeyHealthCheck)>) -> KeyHealthCheck {
    let unhealthy: Vec<(&str, &str)> = checks
        .iter()
        .filter(|(_, c)| c.status == "unhealthy")
        .map(|(label, c)| (label.as_str(), c.message.as_deref().unwrap_or("")))
        .collect();

    let has_data = checks.iter().any(|(_, c)| c.has_data);

    let status = if !unhealthy.is_empty() {
        "unhealthy"
    } else if has_data {
        "healthy"
    } else {
        "no_data"
    };

    let message = if unhealthy.is_empty() {
        None
    } else {
        Some(
            unhealthy
                .iter()
                .map(|(label, msg)| format!("{label}: {msg}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    };

    let needs_reencrypt = if checks.iter().any(|(_, c)| c.needs_reencrypt == Some(true)) {
        Some(true)
    } else if has_data {
        Some(false)
    } else {
        None
    };

    let key_version = checks
        .iter()
        .find(|(_, c)| c.needs_reencrypt == Some(true))
        .or_else(|| checks.iter().find(|(_, c)| c.has_data))
        .and_then(|(_, c)| c.key_version);

    KeyHealthCheck {
        status: status.to_string(),
        has_data,
        key_version,
        needs_reencrypt,
        message,
    }
}

async fn check_stripe_key(
    pool: &PgPool,
    keys: &EncryptionKeySet,
) -> Result<KeyHealthCheck, AppError> {
    let db = StripeConfigRepository::get(pool).await?;
    Ok(combine_key_health(vec![
        (
            "secret_key".to_string(),
            evaluate_key_health(
                keys,
                db.secret_key.as_deref(),
                db.secret_key_nonce.as_deref(),
                Some(db.key_version),
            ),
        ),
        (
            "webhook_secret".to_string(),
            evaluate_key_health(
                keys,
                db.webhook_secret.as_deref(),
                db.webhook_secret_nonce.as_deref(),
                Some(db.key_version),
            ),
        ),
    ]))
}

async fn check_totp_key(
    pool: &PgPool,
    keys: &EncryptionKeySet,
) -> Result<KeyHealthCheck, AppError> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        uuid::Uuid,
        Vec<u8>,
        Vec<u8>,
        i16,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<i16>,
    )> = sqlx::query_as(
        "SELECT id, encrypted_secret, nonce, key_version, \
         pending_encrypted_secret, pending_nonce, pending_key_version FROM user_totp",
    )
    .fetch_all(pool)
    .await?;

    let mut checks = Vec::new();
    for (id, ct, nonce, version, pending_ct, pending_nonce, pending_version) in rows {
        checks.push((
            format!("user_totp {id} (active secret)"),
            evaluate_key_health(keys, Some(&ct), Some(&nonce), Some(version)),
        ));
        checks.push((
            format!("user_totp {id} (pending secret)"),
            evaluate_key_health(
                keys,
                pending_ct.as_deref(),
                pending_nonce.as_deref(),
                pending_version,
            ),
        ));
    }

    Ok(combine_key_health(checks))
}

async fn check_email_key(
    pool: &PgPool,
    keys: &EncryptionKeySet,
) -> Result<KeyHealthCheck, AppError> {
    let row = EmailConfigRepository::get(pool).await?;
    Ok(combine_key_health(vec![
        (
            "smtp_password".to_string(),
            evaluate_key_health(
                keys,
                row.smtp_password.as_deref(),
                row.smtp_password_nonce.as_deref(),
                Some(row.key_version),
            ),
        ),
        (
            "imap_password".to_string(),
            evaluate_key_health(
                keys,
                row.imap_password.as_deref(),
                row.imap_password_nonce.as_deref(),
                Some(row.key_version),
            ),
        ),
    ]))
}

/// the Mirzam API token's `database`-provider ciphertext.
async fn check_mirzam_key(
    pool: &PgPool,
    keys: &EncryptionKeySet,
) -> Result<KeyHealthCheck, AppError> {
    let row = MirzamConfigRepository::get(pool).await?;
    Ok(combine_key_health(vec![(
        "api_token".to_string(),
        evaluate_key_health(
            keys,
            row.api_token.as_deref(),
            row.api_token_nonce.as_deref(),
            Some(row.key_version),
        ),
    )]))
}

/// the Mokosh Google client secret's `database`-provider
/// ciphertext.
async fn check_mokosh_key(
    pool: &PgPool,
    keys: &EncryptionKeySet,
) -> Result<KeyHealthCheck, AppError> {
    let row = MokoshConfigRepository::get(pool).await?;
    Ok(combine_key_health(vec![(
        "google_client_secret".to_string(),
        evaluate_key_health(
            keys,
            row.google_client_secret.as_deref(),
            row.google_client_secret_nonce.as_deref(),
            Some(row.key_version),
        ),
    )]))
}

// SPEC-10.14.3: unknown id is a 404.
/// Dispatch a key health check by key_id. Every id now checks the SAME
/// application key; they differ in which stored secret they read.
async fn run_key_check(
    key_id: &str,
    pool: &PgPool,
    keys: &EncryptionKeySet,
) -> Result<KeyHealthCheck, AppError> {
    match key_id {
        "stripe" => check_stripe_key(pool, keys).await,
        "totp" => check_totp_key(pool, keys).await,
        "email" => check_email_key(pool, keys).await,
        "mirzam" => check_mirzam_key(pool, keys).await,
        "mokosh" => check_mokosh_key(pool, keys).await,
        _ => Err(AppError::not_found(format!("Unknown key: {key_id}"))),
    }
}

// SPEC-10.14.3: registry of encrypted-at-rest stores.
/// All registered key IDs. Update this when a new store is encrypted at rest.
const KEY_IDS: &[&str] = &["stripe", "totp", "email", "mirzam", "mokosh"];

// SPEC-10.14.4: aggregate health, degraded if any store is unhealthy.
/// GET /v1/admin/key-health
/// Aggregated health check for all encryption keys.
pub async fn get_key_health(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let keys = config.app_key_set();

    let mut checks = serde_json::Map::new();
    let mut any_unhealthy = false;

    for &key_id in KEY_IDS {
        let check = run_key_check(key_id, &pool, &keys).await?;
        if check.status == "unhealthy" {
            any_unhealthy = true;
        }
        // `to_value` is practically infallible for the `KeyHealthCheck`
        // struct today (only string + enum fields), but the contract leaks
        // a panic surface that a future numeric field would expose (e.g.
        // an `f64` would serialise NaN as Err). Fail-soft with a null and
        // an error log instead of taking down the whole endpoint.
        let value = serde_json::to_value(&check).unwrap_or_else(|e| {
            tracing::error!(key_id = %key_id, error = %e, "Failed to serialize key health check; emitting null");
            serde_json::Value::Null
        });
        checks.insert(key_id.to_string(), value);
    }

    let overall_status = if any_unhealthy { "degraded" } else { "healthy" };

    Ok(success(
        serde_json::json!({
            "status": overall_status,
            "checks": checks,
        }),
        request_id,
    ))
}

// SPEC-10.14.5: single store health.
/// GET /v1/admin/key-health/{key_id}
pub async fn get_key_health_by_id(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    path: web::Path<String>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let key_id = path.into_inner();
    let check = run_key_check(&key_id, &pool, &config.app_key_set()).await?;
    Ok(success(check, request_id))
}

// =============================================================================
// Key Rotation
// =============================================================================

// SPEC-10.14.6: counts of values on the current key version.
/// GET /v1/admin/key-rotation/{key_id}/status
/// Returns the rotation status for a specific key: how many records are on the
/// current version vs old versions.
pub async fn key_rotation_status(
    req: HttpRequest,
    _admin: AdminUser,
    pool: web::Data<PgPool>,
    config: web::Data<Config>,
    app_key_set: web::Data<EncryptionKeySet>,
    path: web::Path<String>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let key_id = path.into_inner();

    // one key version for every store.
    let current_version = config.app_key_version;

    match key_id.as_str() {
        "totp" => {
            let total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM user_totp")
                .fetch_one(pool.as_ref())
                .await?;
            // A row is current only when its active secret is on the current
            // version AND its pending secret (if any) is too: a pending
            // secret staged on an old version is not a finished rotation.
            let on_current: (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM user_totp WHERE key_version = $1 \
                 AND (pending_key_version IS NULL OR pending_key_version = $1)",
            )
            .bind(current_version)
            .fetch_one(pool.as_ref())
            .await?;

            Ok(success(
                serde_json::json!({
                    "key_id": "totp",
                    "current_version": current_version,
                    "total": total.0,
                    "on_current_version": on_current.0,
                    "on_old_versions": total.0 - on_current.0,
                    "rotation_complete": total.0 == on_current.0,
                }),
                request_id,
            ))
        }
        "stripe" => {
            let db = StripeConfigRepository::get(&pool).await?;
            let has_secrets = db.secret_key.is_some() || db.webhook_secret.is_some();

            let mut present = Vec::new();
            if let (Some(ct), Some(n)) = (db.secret_key.as_deref(), db.secret_key_nonce.as_deref())
            {
                present.push((ct, n));
            }
            if let (Some(ct), Some(n)) = (
                db.webhook_secret.as_deref(),
                db.webhook_secret_nonce.as_deref(),
            ) {
                present.push((ct, n));
            }
            let on_current = present
                .iter()
                .all(|(ct, n)| app_key_set.is_current(ct, n, db.key_version));

            Ok(success(
                singleton_rotation_status("stripe", current_version, has_secrets, on_current),
                request_id,
            ))
        }
        "email" => {
            let row = EmailConfigRepository::get(&pool).await?;
            let has_secrets = row.smtp_password.is_some() || row.imap_password.is_some();

            let mut present = Vec::new();
            if let (Some(ct), Some(n)) = (
                row.smtp_password.as_deref(),
                row.smtp_password_nonce.as_deref(),
            ) {
                present.push((ct, n));
            }
            if let (Some(ct), Some(n)) = (
                row.imap_password.as_deref(),
                row.imap_password_nonce.as_deref(),
            ) {
                present.push((ct, n));
            }
            let on_current = present
                .iter()
                .all(|(ct, n)| app_key_set.is_current(ct, n, row.key_version));

            Ok(success(
                singleton_rotation_status("email", current_version, has_secrets, on_current),
                request_id,
            ))
        }
        "mirzam" => {
            let row = MirzamConfigRepository::get(&pool).await?;
            let (has_secrets, on_current) =
                match (row.api_token.as_deref(), row.api_token_nonce.as_deref()) {
                    (Some(ct), Some(n)) => (true, app_key_set.is_current(ct, n, row.key_version)),
                    _ => (false, true),
                };
            Ok(success(
                singleton_rotation_status("mirzam", current_version, has_secrets, on_current),
                request_id,
            ))
        }
        "mokosh" => {
            let row = MokoshConfigRepository::get(&pool).await?;
            let (has_secrets, on_current) = match (
                row.google_client_secret.as_deref(),
                row.google_client_secret_nonce.as_deref(),
            ) {
                (Some(ct), Some(n)) => (true, app_key_set.is_current(ct, n, row.key_version)),
                _ => (false, true),
            };
            Ok(success(
                singleton_rotation_status("mokosh", current_version, has_secrets, on_current),
                request_id,
            ))
        }
        _ => Err(AppError::not_found(format!("Unknown key: {key_id}"))),
    }
}

// SPEC-10.14.6: zero or one encrypted value.
/// Rotation status for a singleton config row (`stripe_config`, `email_config`):
/// zero or one encrypted record.
fn singleton_rotation_status(
    key_id: &str,
    current_version: i16,
    has_secrets: bool,
    on_current: bool,
) -> serde_json::Value {
    serde_json::json!({
        "key_id": key_id,
        "current_version": current_version,
        "total": if has_secrets { 1 } else { 0 },
        "on_current_version": if has_secrets && on_current { 1 } else { 0 },
        "on_old_versions": if has_secrets && !on_current { 1 } else { 0 },
        "rotation_complete": !has_secrets || on_current,
    })
}

// SPEC-10.14.7: idempotent re-encrypt; undecryptable values are reported, never cleared.
/// POST /v1/admin/key-rotation/{key_id}/reencrypt
/// Re-encrypts every record that is not already on the current key (:
/// one application key, so "not current" covers both an older key version and a
/// row still written under a retired key). Delegates to the same pass the
/// `bunyip-api reencrypt-secrets` subcommand runs, and is idempotent.
pub async fn reencrypt_key(
    req: HttpRequest,
    admin: AdminUser,
    pool: web::Data<PgPool>,
    app_key_set: web::Data<EncryptionKeySet>,
    path: web::Path<String>,
) -> Result<HttpResponse, AppError> {
    let request_id = get_request_id(&req);
    let key_id = path.into_inner();

    let summary = match key_id.as_str() {
        "totp" => crate::reencrypt::reencrypt_totp(&pool, &app_key_set).await?,
        "stripe" => crate::reencrypt::reencrypt_stripe(&pool, &app_key_set).await?,
        "email" => crate::reencrypt::reencrypt_email(&pool, &app_key_set).await?,
        "mirzam" => crate::reencrypt::reencrypt_mirzam(&pool, &app_key_set).await?,
        "mokosh" => crate::reencrypt::reencrypt_mokosh(&pool, &app_key_set).await?,
        _ => return Err(AppError::not_found(format!("Unknown key: {key_id}"))),
    };

    let current_version = app_key_set.current_version;
    let total = summary.rewritten + summary.already_current + summary.undecryptable.len() as u64;

    let audit_log = CreateAuditLog::new(AuditAction::AdminKeyRotation)
        .with_actor(admin.0.sub, &admin.0.email, &admin.0.role)
        .with_metadata(serde_json::json!({
            "key_id": key_id,
            "reencrypted": summary.rewritten,
            "total": total,
            "undecryptable": summary.undecryptable.len(),
            "new_version": current_version,
        }));
    AuditLogRepository::create(&pool, audit_log).await?;

    Ok(success(
        serde_json::json!({
            "key_id": key_id,
            "reencrypted": summary.rewritten,
            "total": total,
            // Values no key in the set decrypts are reported, never cleared: the
            // operator has to supply the missing key and re-run.
            "undecryptable": summary.undecryptable,
            "key_version": current_version,
        }),
        request_id,
    ))
}

// ── Lifecycle event dispatch ──────────────────────────────────────────────────

// SPEC-10.2.16: per-target failures are logged and do not stop the remaining targets.
/// Fire-and-forget helper: POST a lifecycle-event token to every registered
/// `lifecycle_event_uri` for the given `user_id`.  Called via `tokio::spawn`.
pub(crate) async fn dispatch_lifecycle_event(
    provider: Arc<bunyip_oidc::services::oidc_provider::OidcProvider>,
    user_id: uuid::Uuid,
    event_type: &'static str,
) {
    let targets = match provider.lifecycle_event_targets().await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "lifecycle_event_targets query failed");
            return;
        }
    };

    if targets.is_empty() {
        return;
    }

    // previously `.unwrap_or_default` silently fell back to
    // a default reqwest client (no 5s timeout) on a client build failure,
    // and a non-2xx response was treated as delivered. Log the build
    // failure and bail out rather than send with the wrong client; also
    // branch on the response status so an HTTP error is not invisible.
    let http = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                error = %e,
                event_type,
                "dispatch_lifecycle_event: reqwest client build failed; skipping this fire-and-forget pass"
            );
            return;
        }
    };

    for (client_id, uri) in targets {
        match provider.mint_lifecycle_token(user_id, event_type, client_id) {
            Ok(token) => {
                match http
                    .post(&uri)
                    .form(&[("lifecycle_event", &token)])
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status();
                        if !status.is_success() {
                            tracing::warn!(
                                %client_id,
                                %status,
                                event_type,
                                "lifecycle event POST returned non-2xx"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            client_id = %client_id,
                            event_type,
                            "lifecycle event POST failed"
                        );
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    client_id = %client_id,
                    "Failed to mint lifecycle token"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::PgPool;

    // deriving the tier's product id from its mapped price.

    fn price(id: &str, product_id: &str, active: bool) -> StripePriceResponse {
        StripePriceResponse {
            id: id.into(),
            product_id: product_id.into(),
            unit_amount: Some(300),
            currency: "usd".into(),
            recurring_interval: Some("month".into()),
            recurring_interval_count: Some(1),
            active,
        }
    }

    #[test]
    fn derive_product_for_price_returns_the_active_prices_product() {
        let prices = [
            price("price_std", "prod_std", true),
            price("price_ea", "prod_ea", true),
        ];
        assert_eq!(
            derive_product_for_price("Standard", "price_std", &prices, "bunyip").unwrap(),
            "prod_std"
        );
    }

    #[test]
    fn derive_product_for_price_refuses_an_archived_price_by_name() {
        let prices = [price("price_old", "prod_std", false)];
        let err = derive_product_for_price("Standard", "price_old", &prices, "bunyip").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Standard"), "names the tier: {msg}");
        assert!(msg.contains("archived"), "names the reason: {msg}");
    }

    #[test]
    fn derive_product_for_price_refuses_an_invisible_price_naming_the_app_tag() {
        let prices = [price("price_std", "prod_std", true)];
        let err = derive_product_for_price("Early adopter", "price_ghost", &prices, "bunyip")
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("Early adopter"), "names the tier: {msg}");
        assert!(
            msg.contains("app tag `bunyip`"),
            "names the app tag so the admin can fix product metadata: {msg}"
        );
    }

    // a tier shown on the public pricing page must have a price
    // mapped, or `pricing::resolve` drops it and the save reports success on a
    // config the page silently ignores.

    /// The three tiers, all mapped and all shown: the valid state.
    fn all_mapped() -> [(&'static str, bool, bool); 3] {
        [
            ("Free / lifetime", true, true),
            ("Early adopter", true, true),
            ("Standard", true, true),
        ]
    }

    #[test]
    fn visible_tier_with_no_price_is_refused_by_name() {
        for i in 0..3 {
            let mut tiers = all_mapped();
            tiers[i].2 = false;
            let msg = visible_without_price_error(&tiers)
                .unwrap_or_else(|| panic!("{} visible with no price must be refused", tiers[i].0))
                .to_string();
            assert!(msg.contains(tiers[i].0), "names the tier: {msg}");
            assert!(
                msg.contains("is set to show") && msg.contains("has no price selected"),
                "reads as one tier: {msg}"
            );
            for other in all_mapped().iter().filter(|t| t.0 != tiers[i].0) {
                assert!(
                    !msg.contains(other.0),
                    "does not name a mapped tier ({}): {msg}",
                    other.0
                );
            }
        }
    }

    #[test]
    fn every_offending_tier_is_named_in_one_message() {
        let tiers = [
            ("Free / lifetime", true, false),
            ("Early adopter", true, true),
            ("Standard", true, false),
        ];
        let msg = visible_without_price_error(&tiers).unwrap().to_string();
        assert!(
            msg.contains("Free / lifetime and Standard"),
            "names both offenders in one message: {msg}"
        );
        assert!(
            !msg.contains("Early adopter"),
            "does not name the mapped tier: {msg}"
        );
        assert!(
            msg.contains("are set to show") && msg.contains("have no price selected"),
            "reads as more than one tier: {msg}"
        );

        let all_bad = [
            ("Free / lifetime", true, false),
            ("Early adopter", true, false),
            ("Standard", true, false),
        ];
        let msg = visible_without_price_error(&all_bad).unwrap().to_string();
        assert!(
            msg.contains("Free / lifetime, Early adopter and Standard"),
            "names all three: {msg}"
        );
    }

    #[test]
    fn a_mapped_or_hidden_tier_is_accepted() {
        assert!(
            visible_without_price_error(&all_mapped()).is_none(),
            "visible with a price is the valid state"
        );
        // Unmapped is fine as long as the tier is not advertised: that is how a
        // tier is taken off the pricing page.
        let hidden = [
            ("Free / lifetime", false, false),
            ("Early adopter", false, false),
            ("Standard", false, false),
        ];
        assert!(
            visible_without_price_error(&hidden).is_none(),
            "hidden with no price is a valid state"
        );
    }

    #[test]
    fn a_refused_mapping_answers_400() {
        use actix_web::ResponseError;
        let err = visible_without_price_error(&[("Standard", true, false)]).unwrap();
        assert_eq!(err.status_code(), actix_web::http::StatusCode::BAD_REQUEST);
    }

    // a dataset is stale only once it is past the refresh cadence;
    // an unread/unconfigured file (None age) is never "stale" (it is "not
    // present" instead, a distinct state the readout shows separately).
    #[test]
    fn dataset_staleness_tracks_the_refresh_cadence() {
        assert!(
            !dataset_is_stale(None),
            "unconfigured/unreadable is not stale"
        );
        assert!(!dataset_is_stale(Some(0)), "a fresh file is not stale");
        assert!(
            !dataset_is_stale(Some(DATASET_STALE_AFTER_DAYS)),
            "at the threshold is not yet stale"
        );
        assert!(
            dataset_is_stale(Some(DATASET_STALE_AFTER_DAYS + 1)),
            "past the threshold is stale"
        );
    }

    #[test]
    fn dataset_health_reports_unconfigured_cleanly() {
        // Unconfigured: not configured, not present, no age, not stale (never a
        // false alarm for a dataset an operator chose not to deploy).
        let d = dataset_health("X", "X_DB_PATH", None);
        assert!(!d.configured && !d.present && d.age_days.is_none() && !d.stale);
        // A configured but missing file is configured-but-not-present, still not
        // "stale" (you cannot age a file that is not there).
        let d = dataset_health("X", "X_DB_PATH", Some("/no/such/file.BIN"));
        assert!(d.configured && !d.present && d.age_days.is_none() && !d.stale);
    }

    async fn maybe_pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        PgPool::connect(&url).await.ok()
    }

    // --: SMTP password is write-only ------------------------------

    #[test]
    fn email_config_response_never_carries_the_password() {
        // The settings payload must contain no representation of the SMTP
        // password - not the plaintext, not a masked/last-4 form - only the
        // has_smtp_password boolean.
        let resp = crate::models::email::EmailConfigResponse {
            enabled: true,
            smtp_host: "smtp.example.com".into(),
            smtp_port: 587,
            smtp_tls: "starttls".into(),
            smtp_username: "postmaster@example.com".into(),
            has_smtp_password: true,
            from_email: "no-reply@example.com".into(),
            from_name: "Bunyip".into(),
            admin_notification_emails: vec!["ops@example.com".into()],
            source: "database",
            secrets_storage: "database",
            smtp_password_editable: true,
            imap_host: "imap.example.com".into(),
            imap_port: 993,
            imap_username: "support@example.com".into(),
            imap_mailbox: "INBOX".into(),
            imap_enabled: false,
            has_imap_password: false,
            imap_password_editable: true,
            updated_at: None,
            updated_by: None,
        };
        let body = serde_json::to_string(&resp).unwrap();
        assert!(
            body.contains("\"has_smtp_password\":true"),
            "the boolean fact is present"
        );
        assert!(
            !body.contains("smtp_password_masked"),
            "no masked-password field is serialized"
        );
        // The only `password` tokens are the two boolean keys ('s
        // has_smtp_password / smtp_password_editable, plus 's
        // has_imap_password / imap_password_editable); any password value or
        // masked field would add another.
        assert_eq!(
            body.matches("password").count(),
            4,
            "the only password tokens are the four boolean flags (SMTP + IMAP): {body}"
        );
    }

    // --: admin tier move ------------------------------------------

    #[test]
    fn parse_admin_tier_accepts_every_tier_and_rejects_unknown() {
        assert_eq!(
            parse_admin_tier("lifetime").unwrap(),
            MembershipTier::Lifetime
        );
        assert_eq!(parse_admin_tier("free").unwrap(), MembershipTier::Free);
        assert_eq!(
            parse_admin_tier("early_adopter").unwrap(),
            MembershipTier::EarlyAdopter
        );
        assert_eq!(
            parse_admin_tier(" standard ").unwrap(),
            MembershipTier::Standard
        );
        assert!(
            parse_admin_tier("gold").is_err(),
            "an unknown tier is a client error, never a silent downgrade to Standard"
        );
        assert!(parse_admin_tier("").is_err());
    }

    #[test]
    fn cancelled_2fa_plans_no_change() {
        // AC6: a failed 2FA code yields Err before any mutation, so the tier and
        // every slot count stay put.
        assert!(
            plan_admin_tier_move(false, &MembershipTier::Standard, &MembershipTier::Lifetime)
                .is_err()
        );
        assert!(
            plan_admin_tier_move(false, &MembershipTier::Lifetime, &MembershipTier::Standard)
                .is_err()
        );
    }

    #[test]
    fn upgrade_to_lifetime_mints_invoice_and_revokes_sessions() {
        let plan = plan_admin_tier_move(true, &MembershipTier::Standard, &MembershipTier::Lifetime)
            .unwrap();
        assert_eq!(
            plan,
            TierMovePlan {
                create_lifetime_invoice: true,
                revoke_sessions: true
            }
        );
    }

    #[test]
    fn upgrade_between_non_lifetime_tiers_revokes_sessions_without_invoice() {
        let plan = plan_admin_tier_move(
            true,
            &MembershipTier::Standard,
            &MembershipTier::EarlyAdopter,
        )
        .unwrap();
        assert_eq!(
            plan,
            TierMovePlan {
                create_lifetime_invoice: false,
                revoke_sessions: true
            }
        );
    }

    #[test]
    fn downgrade_from_lifetime_revokes_sessions_without_new_invoice() {
        let plan = plan_admin_tier_move(true, &MembershipTier::Lifetime, &MembershipTier::Standard)
            .unwrap();
        assert_eq!(
            plan,
            TierMovePlan {
                create_lifetime_invoice: false,
                revoke_sessions: true
            }
        );
    }

    #[test]
    fn same_tier_move_touches_no_sessions_and_no_invoice() {
        let plan = plan_admin_tier_move(
            true,
            &MembershipTier::EarlyAdopter,
            &MembershipTier::EarlyAdopter,
        )
        .unwrap();
        assert_eq!(
            plan,
            TierMovePlan {
                create_lifetime_invoice: false,
                revoke_sessions: false
            }
        );
    }

    #[test]
    fn members_by_tier_sql_filters_by_tier_and_orders_by_claim_order() {
        // AC4: the members-by-tier list must filter on the tier
        // column, exclude soft-deleted rows, and order oldest-first so
        // early-adopter slot occupancy reads in the order slots were claimed.
        let sql = MEMBERS_BY_TIER_SQL;
        assert!(
            sql.contains("membership_tier, 'standard') = $3"),
            "must filter on the (coalesced) tier bind"
        );
        assert!(
            sql.contains("deleted_at IS NULL"),
            "must exclude soft-deleted"
        );
        assert!(
            sql.contains("ORDER BY created_at ASC"),
            "must order oldest-first for stable slot order"
        );
    }

    #[actix_rt::test]
    async fn admin_update_invalidates_manifest_cache_on_pin_change() {
        let Some(pool) = maybe_pool().await else {
            return;
        };
        let slug = format!("oci-upd-{}", uuid::Uuid::new_v4());
        sqlx::query(
            r#"
            INSERT INTO applications
            (name, slug, display_name, container_name,
             oci_image_owner, oci_image_name, pinned_image_tag)
            VALUES ($1, $1, $1, $1, 'a8n', 'rus', 'v1.0.0')
        "#,
        )
        .bind(&slug)
        .execute(&pool)
        .await
        .unwrap();

        let app_row: (uuid::Uuid,) = sqlx::query_as("SELECT id FROM applications WHERE slug = $1")
            .bind(&slug)
            .fetch_one(&pool)
            .await
            .unwrap();
        let app_id = app_row.0;

        let mc = Arc::new(ManifestCache::new(60));
        mc.insert(
            app_id,
            "v1.0.0",
            bunyip_oci::models::oci::CachedManifest {
                bytes: bytes::Bytes::from_static(b"{}"),
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                digest: "sha256:abc".into(),
            },
        )
        .await;
        assert!(mc.get(app_id, "v1.0.0").await.is_some());

        let update = UpdateApplication {
            display_name: None,
            description: None,
            icon_url: None,
            source_code_url: None,
            release_notes_url: None,
            version: None,
            subdomain: None,
            container_name: None,
            health_check_url: None,
            is_active: None,
            is_hosted: None,
            coming_soon: None,
            maintenance_mode: None,
            maintenance_message: None,
            webhook_url: None,
            forgejo_owner: None,
            forgejo_repo: None,
            pinned_release_tag: None,
            artifact_source: None,
            forgejo_package: None,
            oci_image_owner: None,
            oci_image_name: None,
            pinned_image_tag: Some("v2.0.0".into()),
        };
        let _updated = crate::repositories::ApplicationRepository::update(&pool, app_id, &update)
            .await
            .unwrap();

        // Simulate the handler's invalidation path (we're not going through HTTP).
        mc.invalidate_app(app_id).await;
        assert!(mc.get(app_id, "v1.0.0").await.is_none());

        sqlx::query("DELETE FROM applications WHERE id = $1")
            .bind(app_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    // bunyip-web's `AdminUser`-only extractor never checked
    // verification, so a caller that skips bunyip-web (an at+jwt bearer token,
    // another app in the suite) could exercise every action gated
    // without ever being verification-complete. The scan below is the API-side
    // twin of `bunyip-web/src/handlers/mod.rs`'s `GATED_ACTIONS` /
    // `ESCAPE_HATCH_ACTIONS` scan: it fails the build the moment a gated
    // handler's extractor reverts to `AdminUser`, or an escape hatch gains
    // `VerifiedAdminUser` and re-traps an admin who cannot yet verify because
    // mail is unconfigured.

    /// The bunyip-api handler sources, with the set of gated action functions in
    /// each. Every listed function MUST take `VerifiedAdminUser`, the extractor
    /// that refuses an unverified admin with a 403 naming verification as the
    /// reason.
    const GATED_ACTIONS: &[(&str, &str, &[&str])] = &[
        (
            "bunyip-api/src/handlers/admin.rs",
            include_str!("admin.rs"),
            &[
                "update_user_status",
                "delete_user",
                "update_user_role",
                "update_user_email",
                "verify_user_email",
                "reset_user_two_factor",
                "grant_membership",
                "revoke_membership",
                "admin_reset_password",
                "grant_lifetime_membership",
                "revoke_lifetime_membership",
                "set_user_tier",
            ],
        ),
        (
            "bunyip-api/src/handlers/admin_entitlements.rs",
            include_str!("admin_entitlements.rs"),
            &["grant_entitlement", "revoke_entitlement"],
        ),
        (
            "bunyip-api/src/handlers/feedback.rs",
            include_str!("feedback.rs"),
            &["respond_to_feedback"],
        ),
    ];

    /// The escape-hatch handlers an unverified admin MUST still be able to call
    /// directly, so a mail-less deployment can repair SMTP over the API and the
    /// admin can then verify. Each MUST keep taking the plain
    /// `AdminUser`, never `VerifiedAdminUser`, or the hatch closes.
    const ESCAPE_HATCH_ACTIONS: &[(&str, &str, &[&str])] = &[
        (
            "bunyip-api/src/handlers/admin.rs",
            include_str!("admin.rs"),
            &[
                "update_email_config",
                "test_email_config",
                "send_test_email_message",
            ],
        ),
        (
            "bunyip-api/src/handlers/system_config.rs",
            include_str!("system_config.rs"),
            &["update_system_config"],
        ),
    ];

    /// Return the source slice of the `async fn {name}` signature and body,
    /// bounded by the next top-level item, so a "contains" check cannot leak
    /// into the function above or below it.
    fn fn_body<'a>(source: &'a str, name: &str) -> &'a str {
        let needle = format!("async fn {name}(");
        let start = source
            .find(&needle)
            .unwrap_or_else(|| panic!("async fn {name} not found in source"));
        let rest = &source[start..];
        let end = ["\npub async fn ", "\nasync fn ", "\n#[cfg(test)]"]
            .iter()
            // Skip the signature we start on (offset 0) by searching past it.
            .filter_map(|m| rest[1..].find(m).map(|i| i + 1))
            .min()
            .unwrap_or(rest.len());
        &rest[..end]
    }

    #[test]
    fn every_gated_admin_action_takes_the_verified_extractor() {
        for (path, source, actions) in GATED_ACTIONS {
            for name in *actions {
                assert!(
                    fn_body(source, name).contains("VerifiedAdminUser"),
                    "{path}: {name} is a verification-gated action but does not take \
                     VerifiedAdminUser, so an unverified admin could still call it directly \
                    "
                );
            }
        }
    }

    #[test]
    fn the_escape_hatch_actions_never_take_the_verified_extractor() {
        for (path, source, actions) in ESCAPE_HATCH_ACTIONS {
            for name in *actions {
                assert!(
                    !fn_body(source, name).contains("VerifiedAdminUser"),
                    "{path}: {name} must NOT take VerifiedAdminUser - an unverified admin needs \
                     it to repair mail over the API and then verify, or the admin flow reopens"
                );
            }
        }
    }

    /// the two binaries share no crate a Rust constant could live
    /// in, so the refusal wording is pinned identical by scanning bunyip-web's
    /// own source for its `VERIFICATION_REQUIRED_MESSAGE` literal rather than by
    /// sharing a symbol.
    #[test]
    fn the_verification_message_matches_bunyip_web_word_for_word() {
        let web_src = include_str!("../../../bunyip-web/src/handlers/mod.rs");
        let needle = "pub const VERIFICATION_REQUIRED_MESSAGE: &str =\n    \"";
        let start = web_src
            .find(needle)
            .expect("bunyip-web's VERIFICATION_REQUIRED_MESSAGE const not found")
            + needle.len();
        let end = web_src[start..]
            .find('"')
            .expect("closing quote of bunyip-web's VERIFICATION_REQUIRED_MESSAGE");
        let web_message = &web_src[start..start + end];
        assert_eq!(
            web_message,
            crate::middleware::VERIFICATION_REQUIRED_MESSAGE,
            "bunyip-domain's VERIFICATION_REQUIRED_MESSAGE has drifted from bunyip-web's"
        );
    }
}

#[cfg(test)]
mod key_health_tests {
    use super::*;
    use crate::services::EncryptionKeySet;

    fn test_key() -> [u8; 32] {
        [0xAA; 32]
    }

    fn test_key_set() -> EncryptionKeySet {
        EncryptionKeySet {
            current: test_key(),
            current_version: 1,
            previous: Vec::new(),
        }
    }

    fn key_set_with(current: [u8; 32], version: i16, previous: Vec<[u8; 32]>) -> EncryptionKeySet {
        EncryptionKeySet {
            current,
            current_version: version,
            previous,
        }
    }

    // ---- evaluate_key_health ----

    #[test]
    fn healthy_when_decrypt_succeeds() {
        let ks = test_key_set();
        let (ct, nonce, _) = ks.encrypt(b"test-secret").unwrap();

        let result = evaluate_key_health(&ks, Some(&ct), Some(&nonce), Some(1));

        assert_eq!(result.status, "healthy");
        assert!(result.has_data);
        assert_eq!(result.key_version, Some(1));
        assert_eq!(result.needs_reencrypt, Some(false));
        assert!(result.message.is_none());
    }

    #[test]
    fn unhealthy_when_no_key_in_the_set_matches() {
        let ks = test_key_set();
        let (ct, nonce, _) = ks.encrypt(b"test-secret").unwrap();

        let other = key_set_with([0xBB; 32], 1, Vec::new());
        let result = evaluate_key_health(&other, Some(&ct), Some(&nonce), Some(1));

        assert_eq!(result.status, "unhealthy");
        assert!(result.has_data);
        assert!(result.message.is_some());
    }

    #[test]
    fn unhealthy_when_tampered_ciphertext() {
        let ks = test_key_set();
        let (mut ct, nonce, _) = ks.encrypt(b"test-secret").unwrap();
        ct[0] ^= 0xFF;

        let result = evaluate_key_health(&ks, Some(&ct), Some(&nonce), Some(1));

        assert_eq!(result.status, "unhealthy");
        assert!(result.has_data);
        assert!(result.message.is_some());
    }

    #[test]
    fn no_data_when_both_none() {
        let result = evaluate_key_health(&test_key_set(), None, None, None);

        assert_eq!(result.status, "no_data");
        assert!(!result.has_data);
        assert!(result.key_version.is_none());
        assert!(result.needs_reencrypt.is_none());
        assert!(result.message.is_none());
    }

    #[test]
    fn no_data_when_ciphertext_without_nonce() {
        let ks = test_key_set();
        let (ct, _nonce, _) = ks.encrypt(b"test-secret").unwrap();

        let result = evaluate_key_health(&ks, Some(&ct), None, Some(1));

        assert_eq!(result.status, "no_data");
        assert!(!result.has_data);
    }

    #[test]
    fn no_data_when_nonce_without_ciphertext() {
        let ks = test_key_set();
        let (_ct, nonce, _) = ks.encrypt(b"test-secret").unwrap();

        let result = evaluate_key_health(&ks, None, Some(&nonce), Some(1));

        assert_eq!(result.status, "no_data");
        assert!(!result.has_data);
    }

    #[test]
    fn needs_reencrypt_when_version_mismatch() {
        let ks = test_key_set();
        let (ct, nonce, _) = ks.encrypt(b"test-secret").unwrap();

        // Record is version 1, current version is 2.
        let rotated = key_set_with(test_key(), 2, Vec::new());
        let result = evaluate_key_health(&rotated, Some(&ct), Some(&nonce), Some(1));

        assert_eq!(result.status, "healthy");
        assert_eq!(result.needs_reencrypt, Some(true));
    }

    /// a row still on a retired key reads fine (it is listed in
    /// APP_ENCRYPTION_KEY_PREV) but is flagged for the re-encrypt pass, even
    /// though its stored version matches the current one.
    #[test]
    fn healthy_but_needs_reencrypt_for_a_row_on_a_previous_key() {
        let legacy = key_set_with([0xCC; 32], 1, Vec::new());
        let (ct, nonce, _) = legacy.encrypt(b"legacy-secret").unwrap();

        let consolidated = key_set_with(test_key(), 1, vec![[0xCC; 32]]);
        let result = evaluate_key_health(&consolidated, Some(&ct), Some(&nonce), Some(1));

        assert_eq!(result.status, "healthy");
        assert_eq!(result.needs_reencrypt, Some(true));
    }

    // ---- combine_key_health ----

    #[test]
    fn combine_reports_unhealthy_and_names_the_bad_label() {
        let ks = test_key_set();
        let (ct, nonce, _) = ks.encrypt(b"good").unwrap();
        let healthy = evaluate_key_health(&ks, Some(&ct), Some(&nonce), Some(1));

        let other = key_set_with([0xBB; 32], 1, Vec::new());
        let (bad_ct, bad_nonce, _) = ks.encrypt(b"bad").unwrap();
        let unhealthy = evaluate_key_health(&other, Some(&bad_ct), Some(&bad_nonce), Some(1));

        let combined = combine_key_health(vec![
            ("good_column".to_string(), healthy),
            ("bad_column".to_string(), unhealthy),
        ]);

        assert_eq!(combined.status, "unhealthy");
        assert!(combined.message.unwrap().contains("bad_column"));
    }

    #[test]
    fn combine_reports_healthy_and_needs_reencrypt_when_any_column_does() {
        let ks = test_key_set();
        let (ct, nonce, _) = ks.encrypt(b"current").unwrap();
        let current = evaluate_key_health(&ks, Some(&ct), Some(&nonce), Some(1));

        let legacy = key_set_with([0xCC; 32], 1, Vec::new());
        let (old_ct, old_nonce, _) = legacy.encrypt(b"old").unwrap();
        let consolidated = key_set_with(test_key(), 1, vec![[0xCC; 32]]);
        let needs_reencrypt =
            evaluate_key_health(&consolidated, Some(&old_ct), Some(&old_nonce), Some(1));

        let combined = combine_key_health(vec![
            ("current_column".to_string(), current),
            ("old_column".to_string(), needs_reencrypt),
        ]);

        assert_eq!(combined.status, "healthy");
        assert_eq!(combined.needs_reencrypt, Some(true));
    }

    #[test]
    fn combine_reports_no_data_when_every_column_is_absent() {
        let absent_a = evaluate_key_health(&test_key_set(), None, None, None);
        let absent_b = evaluate_key_health(&test_key_set(), None, None, None);

        let combined = combine_key_health(vec![
            ("a".to_string(), absent_a),
            ("b".to_string(), absent_b),
        ]);

        assert_eq!(combined.status, "no_data");
        assert_eq!(combined.needs_reencrypt, None);
        assert!(!combined.has_data);
    }

    #[test]
    fn combine_reports_needs_reencrypt_false_when_present_column_is_current_and_other_absent() {
        let ks = test_key_set();
        let (ct, nonce, _) = ks.encrypt(b"current").unwrap();
        let current = evaluate_key_health(&ks, Some(&ct), Some(&nonce), Some(1));
        let absent = evaluate_key_health(&ks, None, None, None);

        let combined = combine_key_health(vec![
            ("current_column".to_string(), current),
            ("absent_column".to_string(), absent),
        ]);

        assert_eq!(combined.status, "healthy");
        assert_eq!(combined.needs_reencrypt, Some(false));
    }

    // ---- KEY_IDS registry ----

    #[test]
    fn key_ids_cover_every_at_rest_store() {
        assert!(KEY_IDS.contains(&"stripe"));
        assert!(KEY_IDS.contains(&"totp"));
        assert!(KEY_IDS.contains(&"email"));
        assert!(KEY_IDS.contains(&"mirzam"));
    }

    // ---- KeyHealthCheck serialization ----

    #[test]
    fn serialization_omits_message_when_none() {
        let check = KeyHealthCheck {
            status: "healthy".to_string(),
            has_data: true,
            key_version: Some(1),
            needs_reencrypt: Some(false),
            message: None,
        };
        let json = serde_json::to_value(&check).unwrap();

        assert_eq!(json["status"], "healthy");
        assert_eq!(json["has_data"], true);
        assert_eq!(json["key_version"], 1);
        assert!(json.get("message").is_none());
    }

    #[test]
    fn serialization_includes_message_when_present() {
        let check = KeyHealthCheck {
            status: "unhealthy".to_string(),
            has_data: true,
            key_version: Some(1),
            needs_reencrypt: Some(false),
            message: Some("Decryption failed".to_string()),
        };
        let json = serde_json::to_value(&check).unwrap();

        assert_eq!(json["status"], "unhealthy");
        assert_eq!(json["has_data"], true);
        assert_eq!(json["message"], "Decryption failed");
    }

    // --: admin "Test email" send ----------------------------------

    /// A failed send is a diagnostic result, not an API error: it stays a 200
    /// carrying `ok: false` plus the relay's own text, because a 5xx would be
    /// collapsed to a generic line before the admin ever sees it.
    #[test]
    fn test_send_failure_reports_the_relay_reason_not_a_server_error() {
        let (ok, message) = test_send_outcome(&Ok(()));
        assert!(ok, "a completed send reports ok");
        assert!(!message.is_empty(), "success still names what happened");

        let failed: Result<(), AppError> =
            Err(AppError::internal("Email send error: connection refused"));
        let (ok, message) = test_send_outcome(&failed);
        assert!(!ok, "a failed send is never reported as ok");
        assert_eq!(
            message, "Email send error: connection refused",
            "the relay's own reason reaches the admin, without the internal wrapper"
        );
    }

    fn test_user(role: &str) -> crate::models::User {
        crate::models::User {
            id: uuid::Uuid::new_v4(),
            email: "probe@example.test".to_string(),
            email_verified: true,
            password_hash: None,
            role: role.to_string(),
            stripe_customer_id: None,
            stripe_payment_method_id: None,
            membership_status: "active".to_string(),
            price_locked: false,
            locked_price_id: None,
            locked_price_amount: None,
            grace_period_start: None,
            grace_period_end: None,
            two_factor_enabled: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_login_at: None,
            last_login_country: None,
            login_location_alerts: true,
            deleted_at: None,
            membership_tier: "standard".to_string(),
            trial_ends_at: None,
            lifetime_member: false,
            membership_override_by: None,
            first_name: None,
            last_name: None,
            phone: None,
            has_used_trial: false,
            avatar_updated_at: None,
            is_super_admin: false,
        }
    }

    /// The `AdminUser` extractor is the whole admin restriction on the send
    /// endpoint: no token is a 401 and a non-admin token is a 403, both before
    /// the handler (and therefore the relay) is ever reached.
    #[actix_rt::test]
    async fn test_send_endpoint_is_admin_only() {
        use crate::services::{JwtConfig, JwtService};
        use actix_web::{test, App};

        let jwt = Arc::new(JwtService::new(JwtConfig::from_secret(
            "bunyip-508-test-secret-at-least-32-bytes-long",
            "bunyip-test",
        )));
        let token = jwt
            .create_access_token(&test_user("subscriber"))
            .expect("mint access token");

        let app = test::init_service(
            App::new()
                .app_data(jwt.clone())
                .route("/email/test-send", web::post().to(send_test_email_message)),
        )
        .await;

        let anon = test::TestRequest::post()
            .uri("/email/test-send")
            .to_request();
        assert_eq!(
            test::call_service(&app, anon).await.status().as_u16(),
            401,
            "unauthenticated callers cannot send"
        );

        let subscriber = test::TestRequest::post()
            .uri("/email/test-send")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        assert_eq!(
            test::call_service(&app, subscriber).await.status().as_u16(),
            403,
            "a non-admin token cannot send"
        );
    }
}
