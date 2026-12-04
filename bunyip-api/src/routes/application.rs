//! Application routes

use actix_web::web;

use crate::handlers;

// SPEC-9.24.1: public per-application catalog, docs and downloads
/// Configure application routes
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/applications")
            .route("", web::get().to(handlers::list_applications))
            .route("/{slug}", web::get().to(handlers::get_application))
            .route(
                "/{slug}/downloads",
                web::get().to(handlers::list_app_downloads),
            )
            .route(
                "/{slug}/downloads/{asset_name}",
                web::get().to(handlers::download_asset),
            )
            // Serve a specific recorded historical release, not just the pin.
            .route(
                "/{slug}/downloads/{version}/{asset_name}",
                web::get().to(handlers::download_asset_versioned),
            )
            // Public per-application documentation.
            .route("/{slug}/docs", web::get().to(handlers::list_app_docs))
            .route(
                "/{slug}/docs/{doc_slug}",
                web::get().to(handlers::get_app_doc),
            ),
    );
    // SPEC-9.24.2: own scope so no segment reads as a slug
    // Which applications carry documentation, for the public /docs
    // hub. Its own scope rather than `/applications/...`, so no path segment of
    // it can ever be read as an application slug.
    cfg.service(
        web::scope("/application-docs").route("", web::get().to(handlers::list_documented_apps)),
    );
    // SPEC-9.24.3: group display metadata
    // Application groups: display metadata for grouping the apps.
    cfg.service(
        web::scope("/application-groups")
            .route("", web::get().to(handlers::list_application_groups)),
    );
}
