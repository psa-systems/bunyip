//! Verified-admin-gate integration test.
//!
//! Proves at the HTTP layer that `VerifiedAdminUser` (used on the actions
//! that bunyip-web gates) refuses an admin who is not
//! verification-complete with a 403 naming verification as the reason, accepts
//! one who is, and that plain `AdminUser` (the escape hatch) accepts
//! an unverified admin either way - a caller reaching bunyip-api directly (an
//! at+jwt bearer token, another app in the suite) never passes through
//! bunyip-web's `verification_gate`, so this is the only place that requirement
//! is enforced for that caller.
//!
//! Env-gated the same way the other DB-backed integration tests are: with
//! `RLS_TEST_DATABASE_URL` unset it skips and stays green (bunyip CI has no
//! Postgres service). The URL must point at a throwaway, already-migrated
//! database:
//!
//! ```sh
//! RLS_TEST_DATABASE_URL=postgres://postgres:fixturepw_bunyip_only_nope@localhost/bunyip_732_test \
//!   cargo test -p bunyip-api --test verified_admin_gate -- --nocapture
//! ```

use actix_web::{test, web, App, HttpResponse};
use bunyip_api::config::TierConfig;
use bunyip_api::middleware::{AdminUser, VerifiedAdminUser};
use bunyip_api::models::{CreateUser, User, UserRole};
use bunyip_api::repositories::{MailerSuppressionRepository, UserRepository};
use bunyip_api::services::{AuthService, EmailService, JwtConfig, JwtService};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::sync::{Arc, RwLock};
use uuid::Uuid;

const JWT_SECRET: &str = "bunyip-732-test-secret-at-least-32-bytes-long";

/// Minimal `AuthService` and `EmailService` for an invite-handler app. Both
/// handlers extract them, and actix polls every extractor on a request:
/// without them, the handler answers 500 at extraction time before
/// `VerifiedAdminUser` has a chance to refuse the unverified admin at 403.
fn build_invite_services(pool: PgPool) -> (Arc<AuthService>, Arc<EmailService>) {
    let jwt = JwtService::new(JwtConfig::from_secret(JWT_SECRET, "bunyip-test"));
    let tier = Arc::new(RwLock::new(TierConfig::from_env()));
    let email = Arc::new(EmailService::new_dev());
    let auth = AuthService::new(
        pool,
        jwt,
        tier,
        None,
        email.clone(),
        None,
        false,
        Vec::new(),
        Vec::new(),
    );
    (Arc::new(auth), email)
}

async fn maybe_pool() -> Option<PgPool> {
    let url = std::env::var("RLS_TEST_DATABASE_URL").ok()?;
    let pool = PgPoolOptions::new().connect(&url).await.ok()?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("run migrations");
    Some(pool)
}

/// Delete the rows the test's handlers write for this user before the user
/// itself. `audit_logs.actor_id` and `admin_invites.invited_by` both reference
/// `users(id)` without an `ON DELETE` action (audit history is immutable in
/// production, and an invite carries the originating admin as a product
/// decision); the other per-user tables cascade on the user FK.
async fn cleanup_user(pool: &PgPool, user_id: Uuid) {
    sqlx::query("DELETE FROM audit_logs WHERE actor_id = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("cleanup audit_logs");
    sqlx::query("DELETE FROM admin_invites WHERE invited_by = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("cleanup admin_invites");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("cleanup user");
}

async fn seed_admin(pool: &PgPool) -> User {
    let email = format!("verified-gate-{}@example.test", Uuid::new_v4().simple());
    UserRepository::create(
        pool,
        CreateUser {
            email,
            password_hash: Some("x".to_string()),
            role: UserRole::Admin,
        },
    )
    .await
    .expect("seed admin")
}

fn bearer(jwt: &JwtService, user: &User) -> String {
    format!(
        "Bearer {}",
        jwt.create_access_token(user).expect("mint access token")
    )
}

async fn probe_verified(_admin: VerifiedAdminUser) -> HttpResponse {
    HttpResponse::Ok().finish()
}

async fn probe_plain(_admin: AdminUser) -> HttpResponse {
    HttpResponse::Ok().finish()
}

/// `VerifiedAdminUser` refuses an unverified admin (403, verification named in
/// the body) and accepts one who is verification-complete; `AdminUser` accepts
/// both, which is what keeps the escape hatch open.
#[actix_rt::test]
async fn verified_admin_user_gates_on_verification_status() {
    let Some(pool) = maybe_pool().await else {
        return;
    };
    let jwt = Arc::new(JwtService::new(JwtConfig::from_secret(
        JWT_SECRET,
        "bunyip-test",
    )));

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(jwt.clone())
            .route("/probe-verified", web::get().to(probe_verified))
            .route("/probe-plain", web::get().to(probe_plain)),
    )
    .await;

    // Freshly created admin: no name, email unverified (CreateUser's defaults).
    let unverified = seed_admin(&pool).await;

    let req = test::TestRequest::get()
        .uri("/probe-verified")
        .insert_header(("authorization", bearer(&jwt, &unverified)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status(),
        403,
        "an unverified admin must be refused a verification-gated action"
    );
    let body = test::read_body(resp).await;
    let body_str = String::from_utf8_lossy(&body);
    assert!(
        body_str.contains("Verify your email"),
        "the refusal must name verification as the reason: {body_str}"
    );

    // The plain AdminUser escape-hatch extractor accepts the same unverified
    // admin: the escape hatch must not reopen.
    let req = test::TestRequest::get()
        .uri("/probe-plain")
        .insert_header(("authorization", bearer(&jwt, &unverified)))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        200,
        "an unverified admin must still reach an escape-hatch action"
    );

    // Verification-complete: name present and email verified.
    UserRepository::update_profile(
        &pool,
        unverified.id,
        Some(Some("Ada")),
        Some(Some("Lovelace")),
        Some(None),
    )
    .await
    .expect("set name");
    UserRepository::set_email_verified(&pool, unverified.id)
        .await
        .expect("verify email");
    let verified = UserRepository::find_by_id(&pool, unverified.id)
        .await
        .expect("reload")
        .expect("still exists");

    let req = test::TestRequest::get()
        .uri("/probe-verified")
        .insert_header(("authorization", bearer(&jwt, &verified)))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        200,
        "a verification-complete admin must not be refused"
    );

    cleanup_user(&pool, unverified.id).await;
}

/// The real invite handlers refuse an unverified admin on both
/// create and revoke, and admit a verification-complete one (the extractor
/// passes; the handler then fails on the absent service data, which is not 403).
#[actix_rt::test]
async fn admin_invites_require_a_verified_admin() {
    let Some(pool) = maybe_pool().await else {
        return;
    };
    let jwt = Arc::new(JwtService::new(JwtConfig::from_secret(
        JWT_SECRET,
        "bunyip-test",
    )));
    let (auth_service, email_service) = build_invite_services(pool.clone());
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(jwt.clone())
            .app_data(web::Data::new(auth_service))
            .app_data(web::Data::new(email_service))
            .route(
                "/invites",
                web::post().to(bunyip_api::handlers::create_admin_invite),
            )
            .route(
                "/invites/{invite_id}",
                web::delete().to(bunyip_api::handlers::revoke_admin_invite),
            ),
    )
    .await;

    let user = seed_admin(&pool).await;
    let revoke_uri = format!("/invites/{}", Uuid::new_v4());
    let calls = |user: &User| {
        [
            test::TestRequest::post()
                .uri("/invites")
                .insert_header(("authorization", bearer(&jwt, user)))
                .set_json(serde_json::json!({"email": "new@example.test"}))
                .to_request(),
            test::TestRequest::delete()
                .uri(&revoke_uri)
                .insert_header(("authorization", bearer(&jwt, user)))
                .to_request(),
        ]
    };

    for req in calls(&user) {
        assert_eq!(test::call_service(&app, req).await.status(), 403);
    }

    UserRepository::update_profile(
        &pool,
        user.id,
        Some(Some("Ada")),
        Some(Some("Lovelace")),
        Some(None),
    )
    .await
    .expect("set name");
    UserRepository::set_email_verified(&pool, user.id)
        .await
        .expect("verify email");
    let verified = UserRepository::find_by_id(&pool, user.id)
        .await
        .expect("reload")
        .expect("still exists");
    for req in calls(&verified) {
        assert_ne!(test::call_service(&app, req).await.status(), 403);
    }

    cleanup_user(&pool, user.id).await;
}

/// `DELETE /v1/admin/mailer-suppressions/{address}` refuses an
/// unverified admin and admits a verification-complete one.
#[actix_rt::test]
async fn mailer_suppression_delete_requires_a_verified_admin() {
    let Some(pool) = maybe_pool().await else {
        return;
    };
    let jwt = Arc::new(JwtService::new(JwtConfig::from_secret(
        JWT_SECRET,
        "bunyip-test",
    )));
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(jwt.clone())
            .route(
                "/admin/mailer-suppressions/{address}",
                web::delete().to(bunyip_api::handlers::delete_mailer_suppression),
            ),
    )
    .await;

    let user = seed_admin(&pool).await;
    let address = format!("verified-gate-{}@example.test", Uuid::new_v4().simple());
    MailerSuppressionRepository::upsert(&pool, &address, "bounce", None)
        .await
        .expect("seed suppression");

    let req = test::TestRequest::delete()
        .uri(&format!("/admin/mailer-suppressions/{address}"))
        .insert_header(("authorization", bearer(&jwt, &user)))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        403,
        "an unverified admin must be refused the delete"
    );

    UserRepository::update_profile(
        &pool,
        user.id,
        Some(Some("Ada")),
        Some(Some("Lovelace")),
        Some(None),
    )
    .await
    .expect("set name");
    UserRepository::set_email_verified(&pool, user.id)
        .await
        .expect("verify email");
    let verified = UserRepository::find_by_id(&pool, user.id)
        .await
        .expect("reload")
        .expect("still exists");

    let req = test::TestRequest::delete()
        .uri(&format!("/admin/mailer-suppressions/{address}"))
        .insert_header(("authorization", bearer(&jwt, &verified)))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        200,
        "a verification-complete admin must be admitted"
    );

    cleanup_user(&pool, user.id).await;
}
