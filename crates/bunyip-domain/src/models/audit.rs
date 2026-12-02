//! Audit log and admin notification models

use chrono::{DateTime, Utc};
use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sqlx::FromRow;
use uuid::Uuid;

// SPEC-7.2.70: serde snake_case must equal as_str for every variant.
/// Audit action types
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    UserLogin,
    UserLogout,
    UserRegistered,
    MagicLinkRequested,
    MagicLinkUsed,
    PasswordResetRequested,
    PasswordResetCompleted,
    PasswordChanged,
    MembershipCreated,
    MembershipCanceled,
    MembershipReactivated,
    PaymentSucceeded,
    PaymentFailed,
    GracePeriodStarted,
    GracePeriodEnded,
    AdminUserImpersonated,
    AdminPasswordReset,
    AdminMembershipGranted,
    AdminMembershipRevoked,
    EmailChangeRequested,
    EmailChangeCompleted,
    AdminUserDeactivated,
    AdminUserActivated,
    ApplicationMaintenanceToggled,
    TwoFactorEnabled,
    TwoFactorDisabled,
    TwoFactorVerified,
    TwoFactorRecoveryCodeUsed,
    TwoFactorRecoveryCodesRegenerated,
    /// BUNYIP-355: a user began re-keying their authenticator (a new secret was
    /// staged) and completed it (the new secret became active).
    TwoFactorRekeyStarted,
    TwoFactorRekeyed,
    EmailVerificationRequested,
    EmailVerified,
    /// BUNYIP-221: the initial membership tier was assigned (one of Lifetime
    /// / EarlyAdopter / Standard, with `trial_ends_at` set per the tier). Fires
    /// once per user the moment BOTH email is verified AND first / last name
    /// are present, regardless of which side crosses the threshold last.
    /// Metadata: `{ "trigger": "email_verified" | "profile_completed",
    /// "membership_tier": "<tier>" }`.
    InitialTierGranted,
    FeedbackSubmitted,
    FeedbackResponded,
    FeedbackDeleted,
    FeedbackRestored,
    ApplicationCreated,
    ApplicationDeleted,
    AdminUserRoleChanged,
    AdminUserDeleted,
    /// Admin corrected a user's email address from the admin user-detail
    /// surface (BUNYIP-119). Metadata carries the old + new address and
    /// whether the new address was marked verified in the same edit.
    AdminUserEmailChanged,
    /// Admin force-verified a user's email address without the user
    /// completing the email-verification flow (BUNYIP-119).
    AdminUserEmailVerified,
    /// Admin cleared a user's two-factor authentication (BUNYIP-119),
    /// deleting their TOTP secret + recovery codes so a locked-out user
    /// can re-enrol. Distinct from the user-initiated `TwoFactorDisabled`.
    AdminUserTwoFactorReset,
    ApplicationUpdated,
    // Per-application documentation authoring (BUNYIP-388).
    ApplicationDocCreated,
    ApplicationDocUpdated,
    ApplicationDocDeleted,
    AdminInviteCreated,
    AdminInviteAccepted,
    AdminInviteRevoked,
    AdminStripeConfigUpdated,
    /// BUNYIP-512: an admin archived a plan (a Stripe product with its prices,
    /// or a single price) from the admin Stripe page. Metadata carries the
    /// `product_id` (null for a lone-price archive), the `archived_price_ids`,
    /// and the `member_count` at the time (always 0, since the archive is
    /// refused while members exist).
    AdminStripePlanArchived,
    /// BUNYIP-513: an admin restored an archived plan (a Stripe product or a
    /// single price) from the admin Stripe page, the reverse of
    /// [`AuditAction::AdminStripePlanArchived`]. Metadata carries the restored
    /// `product_id` or `price_id`. Not member-guarded: restoring withdraws
    /// nothing.
    AdminStripePlanUnarchived,
    /// BUNYIP-511: an admin changed what a plan costs by replacing a Stripe
    /// price. A price is immutable in Stripe, so this creates a new price on the
    /// same product, archives the old one, and repoints bunyip's own references
    /// (`tier_config` columns + `stripe_price_entitlements`). Metadata carries
    /// the old and new price ids, the product id, the new amount / currency /
    /// interval, and the list of repointed references.
    AdminStripePriceReplaced,
    AdminTierConfigUpdated,
    /// BUNYIP-431: an admin moved a member to a different membership tier.
    /// Metadata carries `from_tier`, `to_tier`, the target email, and how many
    /// sessions were revoked. Gated on the acting admin's 2FA code.
    AdminTierChanged,
    AdminEmailConfigUpdated,
    /// BUNYIP-561: an admin edited the branding record (product name, tagline,
    /// meta description, Open Graph image). Metadata carries the four submitted
    /// values, which are public copy rather than secrets.
    AdminBrandingUpdated,
    /// BUNYIP-433: an admin ran the SMTP "Test connection" probe. Metadata
    /// carries host/port/tls, the `ok` result, and the failing `stage` (never
    /// the password).
    AdminEmailConnectionTested,
    /// BUNYIP-508: an admin sent the SMTP test message to their own address.
    /// Metadata carries host/port/tls and the `ok` result, never the recipient
    /// address (BUNYIP-265: no raw email addresses in logs).
    AdminTestEmailSent,
    // SPEC-7.2.77: metadata never carries the token.
    /// BUNYIP-997: an admin saved the Mirzam integration settings. Metadata
    /// carries the four settings (public addresses and slugs, not secrets) and
    /// whether the API token changed and to which provider, never the token.
    AdminMirzamConfigUpdated,
    /// BUNYIP-983: an admin saved the Mokosh Google OAuth client. Metadata
    /// carries the client id (public, it travels in every OAuth redirect),
    /// whether the secret changed and to which provider, and the SHA-256 of a
    /// changed secret so two saves can be told apart, never the secret.
    AdminMokoshConfigUpdated,
    AdminAutoBanConfigUpdated,
    AdminKeyRotation,
    /// BUNYIP-353: an account admin downloaded an account backup bundle.
    /// Metadata carries `user_id` and the entitled-app count (never PII).
    AccountBackupCreated,
    /// BUNYIP-353: an account admin restored an account backup bundle.
    /// Metadata carries `user_id`, granted entitlement count, and per-app
    /// restore outcomes (never PII).
    AccountRestored,
    UserAccountDeleted,
    /// BUNYIP-211: outcome of fanning the `account_deleted` webhook out to one
    /// downstream app after a user deleted their account. One row per app per
    /// dispatch (including admin replays); metadata carries `user_id`,
    /// `app_slug`, `status` (`delivered` / `failed`), and `error` on failure.
    AccountDeleteWebhookDispatched,
    DownloadRequested,
    DownloadCompleted,
    DownloadDeniedMembership,
    DownloadDeniedRateLimit,
    DownloadDeniedEntitlement,
    DownloadFailedUpstream,
    OciLoginSucceeded,
    OciLoginFailed,
    OciPullRequested,
    OciPullCompleted,
    OciPullFailedUpstream,
    OciPullDeniedRateLimit,
    OciPullDeniedScope,
    OciPullDeniedEntitlement,
    AdminEntitlementGranted,
    AdminEntitlementRevoked,
    AdminApplicationRestrictionChanged,
    AdminStripePriceMappingChanged,
    /// A refresh token was presented for exchange that had already been
    /// used or revoked. The whole token family is revoked at the same
    /// time. Emitted by `bunyip-oidc` after the family revocation
    /// commits (BUNYIP-88).
    AuthRefreshReuseDetected,
    /// Admin flipped `feedback.is_spam` to TRUE (BUNYIP-92). Moves the
    /// row from the admin's active queue into the Spam tab; reversible
    /// via `FeedbackUnmarkedSpam`.
    FeedbackMarkedSpam,
    /// Admin flipped `feedback.is_spam` back to FALSE. False-positive
    /// recovery path for `FeedbackMarkedSpam`.
    FeedbackUnmarkedSpam,
    /// Admin moved a single feedback row out of `feedback` and into
    /// `feedback_archive` (BUNYIP-93). The same end-state the batch
    /// 90-day `archive_and_purge_closed` job produces, but on-demand.
    /// Reversible via the existing `FeedbackRestored` action.
    FeedbackArchived,
    /// Admin created (or upserted) an `oauth_client_user_tenants`
    /// assignment for a relying party (BUNYIP-61). Metadata carries
    /// `user_id`, `tenant_id`, `role`, and the new `assignment_id`.
    OauthUserTenantAssigned,
    /// Admin deleted an `oauth_client_user_tenants` assignment.
    /// Metadata carries the `assignment_id` (the row is gone so the
    /// (user, tenant) it pointed at is recoverable only from prior
    /// audit log rows).
    OauthUserTenantUnassigned,
    /// Admin lifted an IP auto-ban ahead of its natural expiry
    /// (BUNYIP-319), clearing the in-memory ban map, any accumulated
    /// strikes, and the persisted `ip_bans` row via
    /// `AutoBanService::unban`. Metadata carries the target `ip`.
    AdminIpBanLifted,
    /// Admin cleared a currently-active rate limit ahead of its natural window
    /// expiry (BUNYIP-316) so the affected user can act again immediately.
    /// Covers both `rate_limits`-table throttles (cleared via
    /// `RateLimitRepository::reset`) and the email-verify / email-change resend
    /// limiters (cleared by dropping the user's in-window token rows). Metadata
    /// carries the reset `action`, the raw `key`, and the resolved target
    /// user id / email when the key maps to one.
    AdminRateLimitReset,
    /// Super admin created or updated a persisted `rate_limit_configs` override
    /// (BUNYIP-413). Metadata carries the `action` and the new
    /// `max_requests` / `window_seconds`.
    AdminRateLimitConfigUpdated,
    /// Super admin deleted a persisted `rate_limit_configs` override
    /// (BUNYIP-413), reverting that action to its bootstrap default. Metadata
    /// carries the `action`.
    AdminRateLimitConfigDeleted,
    /// Admin added a principal to the rate-limit whitelist (BUNYIP-933), so
    /// every per-route cap short-circuits for that principal. Metadata
    /// carries `kind` (`user` / `email` / `ip`), `value` and the operator
    /// `reason`.
    AdminRateLimitWhitelistAdded,
    /// Admin removed a principal from the rate-limit whitelist (BUNYIP-933).
    /// Metadata carries the removed row's `kind` and `value`.
    AdminRateLimitWhitelistRemoved,
    /// Super admin banned an IP by hand (BUNYIP-413), the counterpart to
    /// [`AuditAction::AdminIpBanLifted`]. Metadata carries the target `ip`, the
    /// operator `reason` and the ban `expires_at`.
    AdminIpBanCreated,
    /// Admin removed an address from the shared mailer suppression list
    /// (BUNYIP-762), so it can be mailed again. Metadata carries the target
    /// `address`.
    AdminMailerSuppressionDeleted,
    /// An admin changed an application-level deployment setting from the admin
    /// System page (BUNYIP-789). One row per changed key; the old and new
    /// values are on the row, and `metadata.key` names the setting.
    SystemConfigUpdated,
    /// A super admin flipped a feature toggle (BUNYIP-840). Metadata carries `key` and `enabled`.
    AdminFeatureToggleUpdated,
    /// A super admin exported the settings archive (BUNYIP-714 / BUNYIP-715).
    /// Metadata carries the archive's section names, never any value, secret,
    /// hash or passphrase.
    AdminSettingsArchiveExported,
    /// A super admin applied (not previewed) a settings archive
    /// (BUNYIP-714 / BUNYIP-715). Metadata carries the section names plus the
    /// per-section insert/update/delete counts, never values.
    AdminSettingsArchiveImported,
    /// BUNYIP-1096 break-glass CLI: an operator ran `bunyip-api
    /// break-glass-password-reset --email <user>` to mint a one-time password-reset
    /// token outside the email path (the SMTP-outage escape hatch). `actor_id`
    /// is NULL because the subcommand runs in a shell, not as an authenticated
    /// user; `actor_email` carries the literal `break-glass-cli`, `actor_role`
    /// carries `system`. Metadata carries the target email so an audit trail
    /// records who the token was minted for.
    BreakGlassPasswordReset,
}

impl AuditAction {
    // SPEC-7.2.70: exhaustive, one unique string per variant.
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditAction::UserLogin => "user_login",
            AuditAction::UserLogout => "user_logout",
            AuditAction::UserRegistered => "user_registered",
            AuditAction::MagicLinkRequested => "magic_link_requested",
            AuditAction::MagicLinkUsed => "magic_link_used",
            AuditAction::PasswordResetRequested => "password_reset_requested",
            AuditAction::PasswordResetCompleted => "password_reset_completed",
            AuditAction::PasswordChanged => "password_changed",
            AuditAction::MembershipCreated => "membership_created",
            AuditAction::MembershipCanceled => "membership_canceled",
            AuditAction::MembershipReactivated => "membership_reactivated",
            AuditAction::PaymentSucceeded => "payment_succeeded",
            AuditAction::PaymentFailed => "payment_failed",
            AuditAction::GracePeriodStarted => "grace_period_started",
            AuditAction::GracePeriodEnded => "grace_period_ended",
            AuditAction::AdminUserImpersonated => "admin_user_impersonated",
            AuditAction::AdminPasswordReset => "admin_password_reset",
            AuditAction::AdminMembershipGranted => "admin_membership_granted",
            AuditAction::AdminMembershipRevoked => "admin_membership_revoked",
            AuditAction::EmailChangeRequested => "email_change_requested",
            AuditAction::EmailChangeCompleted => "email_change_completed",
            AuditAction::AdminUserDeactivated => "admin_user_deactivated",
            AuditAction::AdminUserActivated => "admin_user_activated",
            AuditAction::ApplicationMaintenanceToggled => "application_maintenance_toggled",
            AuditAction::TwoFactorEnabled => "two_factor_enabled",
            AuditAction::TwoFactorDisabled => "two_factor_disabled",
            AuditAction::TwoFactorVerified => "two_factor_verified",
            AuditAction::TwoFactorRecoveryCodeUsed => "two_factor_recovery_code_used",
            AuditAction::TwoFactorRecoveryCodesRegenerated => {
                "two_factor_recovery_codes_regenerated"
            }
            AuditAction::TwoFactorRekeyStarted => "two_factor_rekey_started",
            AuditAction::TwoFactorRekeyed => "two_factor_rekeyed",
            AuditAction::EmailVerificationRequested => "email_verification_requested",
            AuditAction::EmailVerified => "email_verified",
            AuditAction::InitialTierGranted => "initial_tier_granted",
            AuditAction::FeedbackSubmitted => "feedback_submitted",
            AuditAction::FeedbackResponded => "feedback_responded",
            AuditAction::FeedbackDeleted => "feedback_deleted",
            AuditAction::FeedbackRestored => "feedback_restored",
            AuditAction::ApplicationCreated => "application_created",
            AuditAction::ApplicationDeleted => "application_deleted",
            AuditAction::AdminUserRoleChanged => "admin_user_role_changed",
            AuditAction::AdminUserDeleted => "admin_user_deleted",
            AuditAction::AdminUserEmailChanged => "admin_user_email_changed",
            AuditAction::AdminUserEmailVerified => "admin_user_email_verified",
            AuditAction::AdminUserTwoFactorReset => "admin_user_two_factor_reset",
            AuditAction::ApplicationUpdated => "application_updated",
            AuditAction::ApplicationDocCreated => "application_doc_created",
            AuditAction::ApplicationDocUpdated => "application_doc_updated",
            AuditAction::ApplicationDocDeleted => "application_doc_deleted",
            AuditAction::AdminInviteCreated => "admin_invite_created",
            AuditAction::AdminInviteAccepted => "admin_invite_accepted",
            AuditAction::AdminInviteRevoked => "admin_invite_revoked",
            AuditAction::AdminStripeConfigUpdated => "admin_stripe_config_updated",
            AuditAction::AdminStripePlanArchived => "admin_stripe_plan_archived",
            AuditAction::AdminStripePlanUnarchived => "admin_stripe_plan_unarchived",
            AuditAction::AdminStripePriceReplaced => "admin_stripe_price_replaced",
            AuditAction::AdminTierConfigUpdated => "admin_tier_config_updated",
            AuditAction::AdminTierChanged => "admin_tier_changed",
            AuditAction::AdminEmailConfigUpdated => "admin_email_config_updated",
            AuditAction::AdminBrandingUpdated => "admin_branding_updated",
            AuditAction::AdminEmailConnectionTested => "admin_email_connection_tested",
            AuditAction::AdminTestEmailSent => "admin_test_email_sent",
            AuditAction::AdminMirzamConfigUpdated => "admin_mirzam_config_updated",
            AuditAction::AdminMokoshConfigUpdated => "admin_mokosh_config_updated",
            AuditAction::AdminAutoBanConfigUpdated => "admin_auto_ban_config_updated",
            AuditAction::AccountBackupCreated => "account_backup_created",
            AuditAction::AccountRestored => "account_restored",
            AuditAction::AdminKeyRotation => "admin_key_rotation",
            AuditAction::UserAccountDeleted => "user_account_deleted",
            AuditAction::AccountDeleteWebhookDispatched => "account_delete_webhook_dispatched",
            AuditAction::DownloadRequested => "download_requested",
            AuditAction::DownloadCompleted => "download_completed",
            AuditAction::DownloadDeniedMembership => "download_denied_membership",
            AuditAction::DownloadDeniedRateLimit => "download_denied_rate_limit",
            AuditAction::DownloadDeniedEntitlement => "download_denied_entitlement",
            AuditAction::DownloadFailedUpstream => "download_failed_upstream",
            AuditAction::OciLoginSucceeded => "oci_login_succeeded",
            AuditAction::OciLoginFailed => "oci_login_failed",
            AuditAction::OciPullRequested => "oci_pull_requested",
            AuditAction::OciPullCompleted => "oci_pull_completed",
            AuditAction::OciPullFailedUpstream => "oci_pull_failed_upstream",
            AuditAction::OciPullDeniedRateLimit => "oci_pull_denied_rate_limit",
            AuditAction::OciPullDeniedScope => "oci_pull_denied_scope",
            AuditAction::OciPullDeniedEntitlement => "oci_pull_denied_entitlement",
            AuditAction::AdminEntitlementGranted => "admin_entitlement_granted",
            AuditAction::AdminEntitlementRevoked => "admin_entitlement_revoked",
            AuditAction::AdminApplicationRestrictionChanged => {
                "admin_application_restriction_changed"
            }
            AuditAction::AdminStripePriceMappingChanged => "admin_stripe_price_mapping_changed",
            AuditAction::AuthRefreshReuseDetected => "auth_refresh_reuse_detected",
            AuditAction::FeedbackMarkedSpam => "feedback_marked_spam",
            AuditAction::FeedbackUnmarkedSpam => "feedback_unmarked_spam",
            AuditAction::FeedbackArchived => "feedback_archived",
            AuditAction::OauthUserTenantAssigned => "oauth_user_tenant_assigned",
            AuditAction::OauthUserTenantUnassigned => "oauth_user_tenant_unassigned",
            AuditAction::AdminIpBanLifted => "admin_ip_ban_lifted",
            AuditAction::AdminRateLimitReset => "admin_rate_limit_reset",
            AuditAction::AdminRateLimitConfigUpdated => "admin_rate_limit_config_updated",
            AuditAction::AdminRateLimitConfigDeleted => "admin_rate_limit_config_deleted",
            AuditAction::AdminRateLimitWhitelistAdded => "admin_rate_limit_whitelist_added",
            AuditAction::AdminRateLimitWhitelistRemoved => "admin_rate_limit_whitelist_removed",
            AuditAction::AdminIpBanCreated => "admin_ip_ban_created",
            AuditAction::AdminMailerSuppressionDeleted => "admin_mailer_suppression_deleted",
            AuditAction::SystemConfigUpdated => "system_config_updated",
            AuditAction::AdminFeatureToggleUpdated => "admin_feature_toggle_updated",
            AuditAction::AdminSettingsArchiveExported => "admin_settings_archive_exported",
            AuditAction::AdminSettingsArchiveImported => "admin_settings_archive_imported",
            AuditAction::BreakGlassPasswordReset => "break_glass_password_reset",
        }
    }

    // SPEC-7.2.71, SPEC-7.2.72: exact admin set; keep in step with new Admin* variants.
    pub fn is_admin_action(&self) -> bool {
        matches!(
            self,
            AuditAction::AdminUserImpersonated
                | AuditAction::AdminPasswordReset
                | AuditAction::AdminMembershipGranted
                | AuditAction::AdminMembershipRevoked
                | AuditAction::AdminUserDeactivated
                | AuditAction::AdminUserActivated
                | AuditAction::ApplicationMaintenanceToggled
                | AuditAction::ApplicationCreated
                | AuditAction::ApplicationDeleted
                | AuditAction::ApplicationUpdated
                | AuditAction::AdminUserRoleChanged
                | AuditAction::AdminUserDeleted
                | AuditAction::AdminUserEmailChanged
                | AuditAction::AdminUserEmailVerified
                | AuditAction::AdminUserTwoFactorReset
                | AuditAction::FeedbackResponded
                | AuditAction::FeedbackDeleted
                | AuditAction::FeedbackRestored
                | AuditAction::FeedbackMarkedSpam
                | AuditAction::FeedbackUnmarkedSpam
                | AuditAction::FeedbackArchived
                | AuditAction::OauthUserTenantAssigned
                | AuditAction::OauthUserTenantUnassigned
                | AuditAction::AdminInviteCreated
                | AuditAction::AdminInviteAccepted
                | AuditAction::AdminInviteRevoked
                | AuditAction::AdminStripeConfigUpdated
                | AuditAction::AdminStripePlanArchived
                | AuditAction::AdminStripePlanUnarchived
                | AuditAction::AdminStripePriceReplaced
                | AuditAction::AdminTierConfigUpdated
                | AuditAction::AdminTierChanged
                | AuditAction::AdminEmailConfigUpdated
                | AuditAction::AdminBrandingUpdated
                | AuditAction::AdminEmailConnectionTested
                | AuditAction::AdminTestEmailSent
                | AuditAction::AdminMirzamConfigUpdated
                | AuditAction::AdminMokoshConfigUpdated
                | AuditAction::AdminAutoBanConfigUpdated
                | AuditAction::AccountBackupCreated
                | AuditAction::AccountRestored
                | AuditAction::AdminKeyRotation
                | AuditAction::AdminEntitlementGranted
                | AuditAction::AdminEntitlementRevoked
                | AuditAction::AdminApplicationRestrictionChanged
                | AuditAction::AdminStripePriceMappingChanged
                | AuditAction::AdminIpBanLifted
                | AuditAction::AdminRateLimitReset
                | AuditAction::AdminRateLimitConfigUpdated
                | AuditAction::AdminRateLimitConfigDeleted
                | AuditAction::AdminRateLimitWhitelistAdded
                | AuditAction::AdminRateLimitWhitelistRemoved
                | AuditAction::AdminIpBanCreated
                | AuditAction::AdminMailerSuppressionDeleted
                | AuditAction::SystemConfigUpdated
                | AuditAction::AdminFeatureToggleUpdated
                | AuditAction::AdminSettingsArchiveExported
                | AuditAction::AdminSettingsArchiveImported
                | AuditAction::BreakGlassPasswordReset
        )
    }
}

// SPEC-7.2.73: four levels, default Info.
/// Audit severity levels
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    #[default]
    Info,
    Warning,
    Error,
    Critical,
}

impl AuditSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditSeverity::Info => "info",
            AuditSeverity::Warning => "warning",
            AuditSeverity::Error => "error",
            AuditSeverity::Critical => "critical",
        }
    }

    // SPEC-7.2.74: case-insensitive, unknown is None.
    /// BUNYIP-936: parse the stored spelling back. Case-insensitive on the
    /// enum variants' lowercase form.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Every variant, for the Admin filter dropdown.
    pub const ALL: &'static [AuditSeverity] = &[
        AuditSeverity::Info,
        AuditSeverity::Warning,
        AuditSeverity::Error,
        AuditSeverity::Critical,
    ];
}

// SPEC-7.2.76: nullable actor and resource for system events.
/// Audit log database model
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AuditLog {
    pub id: Uuid,
    pub actor_id: Option<Uuid>,
    pub actor_email: Option<String>,
    pub actor_role: Option<String>,
    pub actor_ip_address: Option<IpNetwork>,
    pub action: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<Uuid>,
    pub old_values: Option<JsonValue>,
    pub new_values: Option<JsonValue>,
    pub metadata: Option<JsonValue>,
    pub is_admin_action: bool,
    pub severity: String,
    pub created_at: DateTime<Utc>,
}

// SPEC-7.2.75: builder defaults to Info severity, all else unset.
/// Data for creating a new audit log entry
#[derive(Debug, Clone)]
pub struct CreateAuditLog {
    pub actor_id: Option<Uuid>,
    pub actor_email: Option<String>,
    pub actor_role: Option<String>,
    pub actor_ip_address: Option<IpNetwork>,
    pub action: AuditAction,
    pub resource_type: Option<String>,
    pub resource_id: Option<Uuid>,
    pub old_values: Option<JsonValue>,
    pub new_values: Option<JsonValue>,
    pub metadata: Option<JsonValue>,
    pub severity: AuditSeverity,
}

impl CreateAuditLog {
    pub fn new(action: AuditAction) -> Self {
        Self {
            actor_id: None,
            actor_email: None,
            actor_role: None,
            actor_ip_address: None,
            action,
            resource_type: None,
            resource_id: None,
            old_values: None,
            new_values: None,
            metadata: None,
            severity: AuditSeverity::Info,
        }
    }

    pub fn with_actor(mut self, id: Uuid, email: &str, role: &str) -> Self {
        self.actor_id = Some(id);
        self.actor_email = Some(email.to_string());
        self.actor_role = Some(role.to_string());
        self
    }

    /// BUNYIP-1096: a system actor (CLI subcommand, scheduled job) that has
    /// no `actor_id`. Keeps the audit row attributable (actor_email +
    /// actor_role) without inventing a user id.
    pub fn with_system_actor(mut self, email: &str, role: &str) -> Self {
        self.actor_id = None;
        self.actor_email = Some(email.to_string());
        self.actor_role = Some(role.to_string());
        self
    }

    pub fn with_ip(mut self, ip: Option<IpNetwork>) -> Self {
        self.actor_ip_address = ip;
        self
    }

    pub fn with_resource(mut self, resource_type: &str, resource_id: Uuid) -> Self {
        self.resource_type = Some(resource_type.to_string());
        self.resource_id = Some(resource_id);
        self
    }

    pub fn with_old_values(mut self, old_values: JsonValue) -> Self {
        self.old_values = Some(old_values);
        self
    }

    pub fn with_new_values(mut self, new_values: JsonValue) -> Self {
        self.new_values = Some(new_values);
        self
    }

    pub fn with_metadata(mut self, metadata: JsonValue) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn with_severity(mut self, severity: AuditSeverity) -> Self {
        self.severity = severity;
        self
    }
}

// SPEC-7.2.78: snake_case wire and stored spelling.
/// Admin notification types
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationType {
    NewSignup,
    PaymentFailed,
    MembershipCanceled,
    GracePeriodExpiring,
    SystemAlert,
    NewFeedback,
}

impl NotificationType {
    pub fn as_str(&self) -> &'static str {
        match self {
            NotificationType::NewSignup => "new_signup",
            NotificationType::PaymentFailed => "payment_failed",
            NotificationType::MembershipCanceled => "membership_canceled",
            NotificationType::GracePeriodExpiring => "grace_period_expiring",
            NotificationType::SystemAlert => "system_alert",
            NotificationType::NewFeedback => "new_feedback",
        }
    }
}

// SPEC-7.2.79: notification_type maps to column "type".
/// Admin notification database model
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AdminNotification {
    pub id: Uuid,
    #[sqlx(rename = "type")]
    pub notification_type: String,
    pub title: String,
    pub message: String,
    pub metadata: Option<JsonValue>,
    pub user_id: Option<Uuid>,
    pub is_read: bool,
    pub read_by: Option<Uuid>,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Data for creating a new admin notification
#[derive(Debug, Clone)]
pub struct CreateAdminNotification {
    pub notification_type: NotificationType,
    pub title: String,
    pub message: String,
    pub metadata: Option<JsonValue>,
    pub user_id: Option<Uuid>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- AuditAction --

    #[test]
    fn audit_action_as_str_covers_all_variants() {
        // Spot-check a few
        assert_eq!(AuditAction::UserLogin.as_str(), "user_login");
        assert_eq!(AuditAction::UserRegistered.as_str(), "user_registered");
        assert_eq!(
            AuditAction::AdminUserImpersonated.as_str(),
            "admin_user_impersonated"
        );
        assert_eq!(
            AuditAction::FeedbackSubmitted.as_str(),
            "feedback_submitted"
        );
        assert_eq!(
            AuditAction::ApplicationDeleted.as_str(),
            "application_deleted"
        );
        assert_eq!(
            AuditAction::AdminUserRoleChanged.as_str(),
            "admin_user_role_changed"
        );
        assert_eq!(AuditAction::AdminUserDeleted.as_str(), "admin_user_deleted");
        assert_eq!(
            AuditAction::ApplicationUpdated.as_str(),
            "application_updated"
        );
    }

    #[test]
    fn audit_action_download_variants() {
        assert_eq!(
            AuditAction::DownloadRequested.as_str(),
            "download_requested"
        );
        assert_eq!(
            AuditAction::DownloadCompleted.as_str(),
            "download_completed"
        );
        assert_eq!(
            AuditAction::DownloadDeniedMembership.as_str(),
            "download_denied_membership"
        );
        assert_eq!(
            AuditAction::DownloadDeniedRateLimit.as_str(),
            "download_denied_rate_limit"
        );
        assert_eq!(
            AuditAction::DownloadFailedUpstream.as_str(),
            "download_failed_upstream"
        );

        assert!(!AuditAction::DownloadRequested.is_admin_action());
        assert!(!AuditAction::DownloadCompleted.is_admin_action());
    }

    #[test]
    fn audit_action_oci_variants() {
        assert_eq!(
            AuditAction::OciLoginSucceeded.as_str(),
            "oci_login_succeeded"
        );
        assert_eq!(AuditAction::OciLoginFailed.as_str(), "oci_login_failed");
        assert_eq!(AuditAction::OciPullRequested.as_str(), "oci_pull_requested");
        assert_eq!(AuditAction::OciPullCompleted.as_str(), "oci_pull_completed");
        assert_eq!(
            AuditAction::OciPullFailedUpstream.as_str(),
            "oci_pull_failed_upstream"
        );
        assert_eq!(
            AuditAction::OciPullDeniedRateLimit.as_str(),
            "oci_pull_denied_rate_limit"
        );
        assert_eq!(
            AuditAction::OciPullDeniedScope.as_str(),
            "oci_pull_denied_scope"
        );

        assert!(!AuditAction::OciPullRequested.is_admin_action());
        assert!(!AuditAction::OciLoginFailed.is_admin_action());
        assert!(!AuditAction::OciPullDeniedScope.is_admin_action());
    }

    #[test]
    fn audit_action_is_admin_action() {
        assert!(AuditAction::AdminUserImpersonated.is_admin_action());
        assert!(AuditAction::AdminPasswordReset.is_admin_action());
        assert!(AuditAction::AdminMembershipGranted.is_admin_action());
        assert!(AuditAction::FeedbackResponded.is_admin_action());
        assert!(AuditAction::ApplicationCreated.is_admin_action());
        assert!(AuditAction::ApplicationDeleted.is_admin_action());
        assert!(AuditAction::ApplicationUpdated.is_admin_action());
        assert!(AuditAction::AdminUserRoleChanged.is_admin_action());
        assert!(AuditAction::AdminUserDeleted.is_admin_action());

        assert!(!AuditAction::UserLogin.is_admin_action());
        assert!(!AuditAction::UserRegistered.is_admin_action());
        assert!(!AuditAction::PasswordChanged.is_admin_action());
        assert!(!AuditAction::FeedbackSubmitted.is_admin_action());
    }

    #[test]
    fn audit_action_admin_mirzam_config_updated() {
        assert_eq!(
            AuditAction::AdminMirzamConfigUpdated.as_str(),
            "admin_mirzam_config_updated"
        );
        assert!(AuditAction::AdminMirzamConfigUpdated.is_admin_action());
    }

    #[test]
    fn audit_action_admin_ip_ban_lifted() {
        assert_eq!(
            AuditAction::AdminIpBanLifted.as_str(),
            "admin_ip_ban_lifted"
        );
        assert!(AuditAction::AdminIpBanLifted.is_admin_action());
    }

    #[test]
    fn audit_action_admin_rate_limit_reset() {
        assert_eq!(
            AuditAction::AdminRateLimitReset.as_str(),
            "admin_rate_limit_reset"
        );
        assert!(AuditAction::AdminRateLimitReset.is_admin_action());
    }

    // -- AuditSeverity --

    #[test]
    fn audit_severity_as_str() {
        assert_eq!(AuditSeverity::Info.as_str(), "info");
        assert_eq!(AuditSeverity::Warning.as_str(), "warning");
        assert_eq!(AuditSeverity::Error.as_str(), "error");
        assert_eq!(AuditSeverity::Critical.as_str(), "critical");
    }

    #[test]
    fn audit_severity_default() {
        let s = AuditSeverity::default();
        assert_eq!(s.as_str(), "info");
    }

    // -- NotificationType --

    #[test]
    fn notification_type_as_str() {
        assert_eq!(NotificationType::NewSignup.as_str(), "new_signup");
        assert_eq!(NotificationType::PaymentFailed.as_str(), "payment_failed");
        assert_eq!(NotificationType::NewFeedback.as_str(), "new_feedback");
    }

    // -- CreateAuditLog builder --

    #[test]
    fn create_audit_log_builder() {
        let user_id = Uuid::new_v4();
        let log = CreateAuditLog::new(AuditAction::UserLogin)
            .with_actor(user_id, "test@example.com", "subscriber")
            .with_resource("user", user_id)
            .with_metadata(serde_json::json!({"key": "value"}))
            .with_severity(AuditSeverity::Warning);

        assert_eq!(log.actor_id, Some(user_id));
        assert_eq!(log.actor_email.as_deref(), Some("test@example.com"));
        assert_eq!(log.actor_role.as_deref(), Some("subscriber"));
        assert_eq!(log.resource_type.as_deref(), Some("user"));
        assert_eq!(log.resource_id, Some(user_id));
        assert!(log.metadata.is_some());
        assert_eq!(log.severity.as_str(), "warning");
    }

    #[test]
    fn create_audit_log_with_old_new_values() {
        let log = CreateAuditLog::new(AuditAction::AdminUserRoleChanged)
            .with_old_values(serde_json::json!({"role": "subscriber"}))
            .with_new_values(serde_json::json!({"role": "admin"}));

        assert_eq!(
            log.old_values,
            Some(serde_json::json!({"role": "subscriber"}))
        );
        assert_eq!(log.new_values, Some(serde_json::json!({"role": "admin"})));
    }

    #[test]
    fn create_audit_log_defaults() {
        let log = CreateAuditLog::new(AuditAction::UserLogout);
        assert!(log.actor_id.is_none());
        assert!(log.actor_email.is_none());
        assert!(log.resource_type.is_none());
        assert!(log.metadata.is_none());
        assert_eq!(log.severity.as_str(), "info");
    }
}
