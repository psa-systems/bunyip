//! Admin panel route table.
//!
//! Lifted out of `main.rs` so the panel's routing lives next to its
//! handlers, the way a8n-tools splits `routes/` from `handlers/`.

use axum::routing::{get, post};
use axum::Router;

use crate::handlers::admin;
use crate::web::AppState;

// SPEC-11.19.1, SPEC-11.19.9: no auth layer here; each handler authorizes the caller.
/// Every route the admin panel owns, merged into the app router by `main`.
pub fn routes() -> Router<AppState> {
    Router::new()
        // SPEC-11.19.2
        .route("/admin", get(admin::dashboard))
        .route("/admin/status", get(admin::system_status))
        .route("/admin/providers/status", get(admin::provider_status_page))
        .route("/admin/audit-logs", get(admin::audit_logs))
        .route("/admin/logs", get(admin::logs))
        .route("/admin/seed", get(admin::seed_data))
        .route("/admin/seed/export", get(admin::seed_export))
        .route("/admin/seed/import", post(admin::seed_import))
        .route("/admin/seed/template", post(admin::seed_load_template))
        // Admin invites (send / list / revoke).
        .route(
            "/admin/invites",
            get(admin::invites).post(admin::invite_create),
        )
        .route(
            "/admin/invites/{invite_id}/revoke",
            post(admin::invite_revoke),
        )
        .route("/admin/ip-bans", get(admin::ip_bans))
        .route("/admin/ip-bans/add", post(admin::ip_ban_create))
        .route("/admin/ip-bans/unban", post(admin::ip_unban))
        .route("/admin/rate-limits", get(admin::rate_limits))
        .route("/admin/rate-limits/reset", post(admin::rate_limit_reset))
        .route(
            "/admin/rate-limits/config",
            post(admin::rate_limit_config_save),
        )
        .route(
            "/admin/rate-limits/config/reset",
            post(admin::rate_limit_config_reset),
        )
        // Whitelist CRUD. Add + remove each audit on the API.
        .route(
            "/admin/rate-limits/whitelist/add",
            post(admin::rate_limit_whitelist_add),
        )
        .route(
            "/admin/rate-limits/whitelist/remove",
            post(admin::rate_limit_whitelist_remove),
        )
        // SPEC-11.19.3
        .route("/admin/users", get(admin::users))
        .route("/admin/users/{id}", get(admin::user_detail))
        .route("/admin/users/{id}/role", post(admin::user_role))
        .route("/admin/users/{id}/email", post(admin::user_email))
        .route(
            "/admin/users/{id}/email/verify",
            post(admin::user_verify_email),
        )
        .route(
            "/admin/users/{id}/two-factor/reset",
            post(admin::user_reset_2fa),
        )
        .route("/admin/users/{id}/delete", post(admin::user_delete))
        .route("/admin/users/{id}/suspend", post(admin::user_suspend))
        .route("/admin/users/{id}/reactivate", post(admin::user_reactivate))
        .route(
            "/admin/users/{id}/reset-password",
            post(admin::user_reset_password),
        )
        .route(
            "/admin/users/{id}/lifetime",
            post(admin::user_grant_lifetime),
        )
        .route(
            "/admin/users/{id}/lifetime/revoke",
            post(admin::user_revoke_lifetime),
        )
        .route("/admin/users/{id}/tier", post(admin::user_set_tier))
        .route("/admin/memberships", get(admin::memberships))
        .route(
            "/admin/memberships/{user_id}/grant",
            post(admin::membership_grant),
        )
        .route(
            "/admin/memberships/{user_id}/revoke",
            post(admin::membership_revoke),
        )
        // SPEC-11.19.4: literal tab paths register before the `{id}` route.
        .route("/admin/feedback", get(admin::feedback))
        .route("/admin/feedback/export", get(admin::feedback_export))
        // Tab + archive routes register BEFORE the `{id}` detail route so
        // axum's matcher does not interpret the literal `closed` / `spam`
        // / `archive` as a feedback id.
        .route("/admin/feedback/closed", get(admin::feedback_closed))
        .route("/admin/feedback/spam", get(admin::feedback_spam))
        .route("/admin/feedback/archive", get(admin::feedback_archive))
        .route(
            "/admin/feedback/archive/{archive_id}/restore",
            post(admin::feedback_restore),
        )
        .route("/admin/feedback/{id}", get(admin::feedback_detail))
        .route(
            "/admin/feedback/{id}/respond",
            post(admin::feedback_respond),
        )
        .route(
            "/admin/feedback/{id}/attachments/{attachment_id}",
            get(admin::feedback_attachment),
        )
        .route("/admin/feedback/{id}/status", post(admin::feedback_status))
        .route(
            "/admin/feedback/{id}/mark-spam",
            post(admin::feedback_mark_spam),
        )
        .route(
            "/admin/feedback/{id}/unmark-spam",
            post(admin::feedback_unmark_spam),
        )
        .route(
            "/admin/feedback/{id}/archive",
            post(admin::feedback_archive_action),
        )
        .route("/admin/feedback/{id}/delete", post(admin::feedback_delete))
        // SPEC-11.19.5
        .route(
            "/admin/applications",
            get(admin::applications).post(admin::application_create),
        )
        .route("/admin/applications/new", get(admin::application_new))
        .route(
            "/admin/applications/{id}/edit",
            get(admin::application_edit),
        )
        .route(
            "/admin/applications/{id}/distribution",
            post(admin::application_distribution_save),
        )
        .route(
            "/admin/applications/{id}/delete",
            post(admin::application_delete),
        )
        .route(
            "/admin/applications/{id}/field",
            post(admin::application_field),
        )
        .route(
            "/admin/applications/{id}/group",
            post(admin::application_set_group),
        )
        .route(
            "/admin/applications/reorder",
            post(admin::application_reorder),
        )
        // Per-application documentation manager (admin authoring).
        .route(
            "/admin/applications/{id}/docs",
            get(admin::application_docs).post(admin::application_doc_create),
        )
        .route(
            "/admin/applications/{id}/docs/{doc_id}",
            post(admin::application_doc_update),
        )
        .route(
            "/admin/applications/{id}/docs/{doc_id}/delete",
            post(admin::application_doc_delete),
        )
        // Application groups
        .route(
            "/admin/application-groups",
            get(admin::application_groups).post(admin::application_group_create),
        )
        .route(
            "/admin/application-groups/new",
            get(admin::application_group_new),
        )
        .route(
            "/admin/application-groups/{id}/edit",
            get(admin::application_group_edit),
        )
        .route(
            "/admin/application-groups/{id}",
            post(admin::application_group_save),
        )
        .route(
            "/admin/application-groups/{id}/delete",
            post(admin::application_group_delete),
        )
        .route("/admin/entitlements", get(admin::entitlements))
        .route(
            "/admin/applications/{slug}/restricted-toggle",
            post(admin::set_app_restricted),
        )
        .route(
            "/admin/users/{user_id}/entitlements",
            get(admin::user_entitlements),
        )
        .route(
            "/admin/users/{user_id}/entitlements/grant",
            post(admin::grant_user_entitlement_h),
        )
        .route(
            "/admin/users/{user_id}/entitlements/revoke",
            post(admin::revoke_user_entitlement_h),
        )
        // SPEC-11.19.6
        .route(
            "/admin/tier-settings",
            get(admin::tier_settings).post(admin::tier_settings_save),
        )
        // The feature-toggle registry, one form per toggle.
        .route(
            "/admin/features",
            get(admin::feature_toggles).post(admin::feature_toggle_save),
        )
        // The tier -> Stripe price catalog mapping moved back here
        // from the Stripe page (its own form + save, alongside slots/trials).
        .route(
            "/admin/tier-settings/catalog",
            post(admin::stripe_catalog_save),
        )
        // The product name, tagline and sharing metadata.
        // Plus the palette (same form) and the brand images (one
        // multipart form per slot).
        .route(
            "/admin/branding",
            get(admin::branding).post(admin::branding_save),
        )
        // SPEC-11.19.7
        .route(
            "/admin/branding/assets/{slot}",
            post(admin::branding_asset_upload).layer(
                // Raise the default axum 2 MB body limit so a 2 MiB image plus
                // multipart overhead fits. The API's own ImagePolicy is the
                // authoritative cap.
                axum::extract::DefaultBodyLimit::max(3 * 1024 * 1024),
            ),
        )
        .route(
            "/admin/branding/assets/{slot}/clear",
            post(admin::branding_asset_clear),
        )
        .route("/admin/email", get(admin::email).post(admin::email_save))
        // Mailer suppression list (view / remove).
        .route(
            "/admin/mailer-suppressions",
            get(admin::mailer_suppressions),
        )
        .route(
            "/admin/mailer-suppressions/{address}/delete",
            post(admin::mailer_suppression_delete),
        )
        .route(
            "/admin/system-config",
            get(admin::system_config).post(admin::system_config_save),
        )
        // Settings archive admin page. Export is a form-driven
        // streaming download; import is a multipart upload parsed here and
        // forwarded as JSON. The 33 MiB cap matches the api-side JSON limit.
        .route("/admin/settings-archive", get(admin::settings_archive_page))
        .route(
            "/admin/settings-archive/export",
            post(admin::settings_archive_export),
        )
        .route(
            "/admin/settings-archive/import",
            post(admin::settings_archive_import)
                .layer(axum::extract::DefaultBodyLimit::max(33 * 1024 * 1024)),
        )
        .route("/admin/email/test", post(admin::email_test))
        .route("/admin/email/test-send", post(admin::email_test_send))
        // The Mirzam integration settings and connection check.
        .route("/admin/mirzam", get(admin::mirzam).post(admin::mirzam_save))
        .route("/admin/mirzam/check", post(admin::mirzam_check))
        // The Mokosh host settings (the Google OAuth client the
        // host-secrets route serves).
        .route("/admin/mokosh", get(admin::mokosh).post(admin::mokosh_save))
        .route(
            "/admin/auto-ban-settings",
            get(admin::auto_ban_settings).post(admin::auto_ban_settings_save),
        )
        .route("/admin/stripe", get(admin::stripe).post(admin::stripe_save))
        // Stripe product + price management (create + archive).
        // Plus the reverse (unarchive) for both.
        .route("/admin/stripe/products", post(admin::stripe_product_create))
        // Edit a product's name/description in place.
        .route(
            "/admin/stripe/products/{id}",
            post(admin::stripe_product_edit),
        )
        .route(
            "/admin/stripe/products/{id}/archive",
            post(admin::stripe_product_archive),
        )
        .route(
            "/admin/stripe/products/{id}/unarchive",
            post(admin::stripe_product_unarchive),
        )
        .route("/admin/stripe/prices", post(admin::stripe_price_create))
        // Replace a price (create new + repoint refs + archive old).
        .route(
            "/admin/stripe/prices/{id}/replace",
            post(admin::stripe_price_replace),
        )
        .route(
            "/admin/stripe/prices/{id}/archive",
            post(admin::stripe_price_archive),
        )
        .route(
            "/admin/stripe/prices/{id}/unarchive",
            post(admin::stripe_price_unarchive),
        )
        // Stripe webhook-endpoint management (backend already existed).
        .route("/admin/stripe/webhooks", post(admin::stripe_webhook_create))
        .route(
            "/admin/stripe/webhooks/{id}/delete",
            post(admin::stripe_webhook_delete),
        )
        // Tier -> Stripe price/product mapping moved from the Pricing tiers page.
        // Account backup & restore, reached from the Backup add-on
        // tile on /applications.
        // SPEC-11.19.8: restore upload is capped at 9 MiB.
        .route("/integrations/backup", get(admin::backup_settings))
        .route("/integrations/backup/download", get(admin::backup_download))
        .route(
            "/integrations/backup/restore",
            post(admin::backup_restore).layer(
                // Raise the default axum 2 MB body limit for the restore upload;
                // the bundle embeds each entitled app's backup. Matches the
                // API's 8 MiB restore ceiling plus multipart overhead.
                axum::extract::DefaultBodyLimit::max(9 * 1024 * 1024),
            ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the admin router so an axum path-literal regression (a `:name`
    /// capture or a matchit conflict) fails `cargo test` instead of only
    /// panicking at process start. The router returned from `routes()` is
    /// still generic over `AppState`; letting the compiler monomorphize and
    /// run the matchit constructor on every literal is what this exercises.
    #[test]
    fn admin_routes_builds() {
        let _router = routes();
    }
}
