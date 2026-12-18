//! Organization and team routes.
//!
//! All routes stay mounted; the service layer refuses with a 404 when
//! `TierConfig::orgs_enabled` is off, matching the feature-flag pattern
//! (route mounted, feature invisible).

use actix_web::web;

use crate::handlers;

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/organization")
            .route("", web::get().to(handlers::get_my_organization))
            .route("", web::post().to(handlers::create_my_organization))
            .route("", web::put().to(handlers::update_my_organization))
            .route("/teams", web::get().to(handlers::list_teams))
            .route("/teams", web::post().to(handlers::create_team))
            .route("/teams/{id}", web::put().to(handlers::update_team))
            .route("/teams/{id}", web::delete().to(handlers::delete_team))
            .route(
                "/teams/{id}/members",
                web::get().to(handlers::list_team_members),
            )
            .route(
                "/teams/{id}/members",
                web::post().to(handlers::add_team_member),
            )
            .route(
                "/teams/{id}/members/{user_id}",
                web::put().to(handlers::update_team_member_role),
            )
            .route(
                "/teams/{id}/members/{user_id}",
                web::delete().to(handlers::remove_team_member),
            ),
    );
    // Federated-consumer list of the caller's org memberships. Plural
    // scope so it never collides with `/memberships/*` (billing state) or
    // the singular `/organization` (the one the caller owns). Always 200
    // with [] when the caller has no org yet, so consumers treat empty
    // as "no memberships" rather than "endpoint missing".
    cfg.service(web::scope("/organizations").route(
        "/me/memberships",
        web::get().to(handlers::list_my_memberships),
    ));
}
