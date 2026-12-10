//! bunyip-api - backend API binary crate.
//!
//! The shared layers live in [`bunyip_domain`]; the OCI and OIDC subsystems live
//! in [`bunyip_oci`] and [`bunyip_oidc`]. This crate re-exports the core layers
//! under their original module names so the main-app handlers and routes keep
//! using `crate::models`, `crate::services`, `crate::errors`, etc. unchanged,
//! and hosts the main-app `handlers` and `routes` themselves.

// SPEC-9.1.10
pub use bunyip_domain::{
    config, config_providers, errors, feature_toggles, middleware, models, repositories, responses,
    services, validation,
};

// SPEC-9.1.11
pub mod access_log;
pub mod branding_assets;
pub mod break_glass;
pub mod compress;
pub mod config_status;
pub mod db;
pub mod db_metrics;
pub mod error_log;
pub mod extractors;
pub mod handlers;
pub mod host_config;
pub mod host_secrets;
pub mod machine_client;
pub mod migrate_reconcile;
pub mod mirzam_sync;
pub mod mokosh_backup;
pub mod provider_status;
pub mod rate_limit_floor;
pub mod reconcile_prices;
pub mod reencrypt;
pub mod root_span;
pub mod routes;
pub mod secrets;
pub mod seed;
pub mod settings_archive;
pub mod support_ingest;
pub mod version;

// Re-export commonly used types
// SPEC-9.1.10
pub use config::Config;
pub use errors::AppError;
pub use responses::{ApiResponse, ResponseMeta};

// SPEC-9.1.12: single source for the bootstrap bin and the probe
/// The two seeded E2E account emails under `BUNYIP_E2E_ACCOUNT_DOMAIN`, or
/// `None` when that variable is unset or blank. There is no default domain.
pub fn e2e_account_emails() -> Option<[String; 2]> {
    let domain = config::secret_env("BUNYIP_E2E_ACCOUNT_DOMAIN")?;
    let domain = domain.trim();
    (!domain.is_empty()).then(|| [format!("e2e-user@{domain}"), format!("e2e-admin@{domain}")])
}
