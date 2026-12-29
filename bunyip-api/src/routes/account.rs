//! Account routes: account-level backup and restore.

use actix_web::web;

use crate::handlers;
use crate::services::BACKUP_MAX_BYTES;

// SPEC-9.23.9: 8 MiB JSON limit applies to this scope only
/// Configure account routes.
///
/// `BACKUP_MAX_BYTES` is the shared ceiling the backup service enforces at
/// serialize time; keeping the restore body limit on the same constant means
/// the create-side preflight and the restore-side cap cannot drift apart.
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/account")
            .app_data(web::JsonConfig::default().limit(BACKUP_MAX_BYTES))
            .route(
                "/backup",
                web::get().to(handlers::account_backup::download_backup),
            )
            .route(
                "/restore",
                web::post().to(handlers::account_backup::restore_backup),
            ),
    );
}
