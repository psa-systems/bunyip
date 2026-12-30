mod announcements;
mod api;
mod auth;
mod branding;
mod client_ip;
mod config;
mod csrf;
mod feature_flags;
mod handlers;
mod routes;
mod security;
mod server_status;
mod skin;
mod ttl_cache;
mod util;
mod views;
mod web;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::header::{HeaderValue, CACHE_CONTROL};
use axum::routing::get;
use axum::Router;
use tower::ServiceBuilder;
use tower_http::compression::predicate::{DefaultPredicate, NotForContentType};
use tower_http::compression::{CompressionLayer, Predicate};
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;

// SPEC-11.1.13: immutable year-long cache for /assets; every reference carries a build-derived ?v=.
/// `/assets/*` is immutable for a year. Every reference in the markup
/// carries a build-derived `?v=` (`views::layout::asset`), so a deploy
/// gets fresh URLs and a repeat navigation issues zero asset requests. Without
/// `Cache-Control` the file service sends only `Last-Modified`, and in a
/// container built from a fresh checkout those mtimes are as young as the
/// deploy, so heuristic freshness starts near zero and every reference was
/// revalidated on the next navigation.
const ASSET_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

// SPEC-11.1.18: skip gzip for already-compressed payloads so Content-Length survives downloads.
/// `DefaultPredicate` compresses everything except gRPC, `image/*`,
/// `text/event-stream` and bodies under 32 bytes, so the BFF ran
/// gzip over every byte of an already-compressed multi-megabyte installer
/// relayed by `handlers::dashboard::download_asset` for a ratio near 1.0 - and
/// engaging the encoder drops the forwarded `Content-Length`, which is what
/// killed the browser's download progress bar. Content type is the property
/// that actually decides whether compression helps, so exempt the types the
/// release pipeline emits rather than splitting the router by route.
fn compression_predicate() -> impl Predicate {
    DefaultPredicate::new()
        .and(NotForContentType::const_new("application/octet-stream"))
        .and(NotForContentType::const_new("application/gzip"))
        .and(NotForContentType::const_new("application/zip"))
        .and(NotForContentType::const_new("application/x-tar"))
        .and(NotForContentType::const_new("application/x-xz"))
        // The vendored webfonts are already compressed; `DefaultPredicate`
        // exempts `image/*` but has no equivalent for fonts.
        .and(NotForContentType::const_new("font/"))
}

// SPEC-11.1.1, SPEC-11.1.2: startup order; the listener binds only after both startup fetches return.
#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cfg = Arc::new(config::Config::from_env());
    let api = api::Api::new(&cfg.api_url);
    let bind_addr = cfg.bind_addr.clone();
    // Pin the browser-facing bunyip-api origin into the layout module so
    // every authenticated shell can emit an SSE subscriber that connects to
    // `<api_url>/v1/events` without threading the config through 45 handler
    // call sites.
    //
    // Use the PUBLIC origin (not the internal `api_url` used by the BFF for
    // outbound server-to-server HTTP). On dev they're the same loopback
    // origin so nothing changes; on prod / dev-sso the internal `api_url`
    // is the docker hostname `bunyip-api-app:4401`, which the browser
    // cannot resolve AND is HTTP from an HTTPS page, so the EventSource
    // would be Mixed-Content-blocked. `api_public_origin` defaults to
    // `api_url` to preserve dev behaviour and overrides via
    // `BUNYIP_API_PUBLIC_ORIGIN` in production.
    // web-kit's asset() helper reads the consumer's build version through
    // an installed cell (web-kit has no build script of its own).
    // SPEC-11.1.3: SSE origin is the browser-facing api_public_origin, never the internal api_url.
    views::layout::install_asset_version(env!("ASSET_VERSION"));
    views::layout::install_sse_api_origin(cfg.api_public_origin.clone());
    // Gate the Community nav entry on whether a Let's Chat instance is
    // configured (BUNYIP_COMMUNITY_URL).
    views::layout::install_community_enabled(cfg.community_enabled());
    // Nothing to install for the palette. The theme CSS and the two
    // browser-chrome colours come from the branding record fetched below,
    // and an empty field omits its markup.
    // The share image an unbranded deployment falls back to. The branding
    // record still wins when an admin has uploaded one.
    views::layout::install_default_share_image(cfg.default_share_image());
    // The product name, tagline, meta description and Open Graph image
    // come from the admin-managed branding record, not environment
    // variables.
    // One blocking fetch before the listener binds, so the first render already
    // carries the brand; a failure logs and serves unbranded while the refresh
    // task below keeps retrying. Nothing substitutes a compiled-in literal.
    // SPEC-2.3.1: one blocking fetch before the listener binds; a failure
    // falls back to the unbranded default instead of aborting startup, and
    // the refresh task below retries on an interval.
    branding::load_at_startup(&api).await;
    branding::spawn_refresh(api.clone());
    // The organizations and teams switch, read from bunyip-api's
    // feature-flags probe and installed into the cell the nav and the
    // flagged routes read. Same shape as the branding load above: one
    // bounded read
    // before the listener binds, then an interval refresh. An unreadable flag
    // leaves the feature dark rather than guessing it on.
    feature_flags::load_at_startup(&api).await;
    feature_flags::spawn_refresh(api.clone());
    // While bunyip-api is unreachable, poll its /health on an interval
    // and clear the app-wide "service unavailable" banner on recovery.
    // Idle (no network) while healthy; detection itself is reactive in
    // `Api::send`. Uses the internal `api_url` (the BFF's server-to-server
    // origin), not the public SSE origin.
    server_status::spawn_recovery_poll(cfg.api_url.clone());
    // SPEC-11.1.4, SPEC-11.2.1: one TTL cache per near-static chrome payload.
    let state = web::AppState {
        api,
        cfg: Arc::clone(&cfg),
        // Coalesce the per-render /v1/pricing fetch behind a short TTL.
        pricing_cache: Arc::new(ttl_cache::TtlCache::new(
            "/v1/pricing",
            "PricingResponse",
            "the /pricing page and its nav and footer links",
            std::time::Duration::from_secs(ttl_cache::PRICING_CACHE_TTL_SECS),
        )),
        // The same treatment for the other two near-static payloads the
        // chrome reads on every render.
        applications_cache: Arc::new(ttl_cache::TtlCache::new(
            "/v1/applications",
            "Vec<Application>",
            "the landing page's application cards",
            std::time::Duration::from_secs(ttl_cache::APPLICATIONS_CACHE_TTL_SECS),
        )),
        setup_status_cache: Arc::new(ttl_cache::TtlCache::new(
            "/v1/auth/setup/status",
            "SetupStatus",
            "the subscribe CTA and the onboarding email gate",
            std::time::Duration::from_secs(ttl_cache::SETUP_STATUS_CACHE_TTL_SECS),
        )),
        // The /docs section menu's application half.
        documented_apps_cache: Arc::new(ttl_cache::TtlCache::new(
            "/v1/application-docs",
            "Vec<DocumentedApp>",
            "the /docs hub's application documentation section",
            std::time::Duration::from_secs(ttl_cache::DOCUMENTED_APPS_CACHE_TTL_SECS),
        )),
        // SPEC-11.29.18: the landing page's announcement cards.
        announcements_cache: Arc::new(announcements::new_cache(std::time::Duration::from_secs(
            announcements::ANNOUNCEMENTS_CACHE_TTL_SECS,
        ))),
    };

    use skin::public;

    let app = build_app_router()
        // Hosts the edge proxy's catch-all forwards get the unknown-host
        // 404, not the site. Inside the CSRF and CSP layers.
        // SPEC-11.1.15: innermost layer; layers added later wrap earlier ones.
        .layer(axum::middleware::from_fn_with_state(
            cfg.clone(),
            public::unknown_host_gate,
        ))
        // Origin / Referer CSRF defense on every state-changing POST.
        // Refuses cross-origin form submissions before the handler runs.
        // bunyip-web mounts no OIDC protocol endpoint (its `/oauth2/consent`
        // handler authenticates the caller only via the session cookie), so
        // it wires an empty exemption list. The full synchronizer-token
        // middleware on top of this is a follow-up.
        // SPEC-11.1.16: empty exemption list, so no path skips the Origin check.
        .layer(axum::middleware::from_fn_with_state(
            &[] as &'static [&'static str],
            csrf::enforce_origin_with,
        ))
        // Resolve the end-user IP once per request (honouring bunyip-web's
        // own trusted proxy) and scope it into a task-local so every
        // outbound /v1 call forwards it to bunyip-api as X-Forwarded-For.
        // Needs the socket peer, so `serve` below uses
        // `into_make_service_with_connect_info` to surface `ConnectInfo`.
        // SPEC-11.1.17, SPEC-2.3.3: needs ConnectInfo from the serve call below.
        .layer(axum::middleware::from_fn_with_state(
            // The moved middleware takes just the trusted-proxy CIDRs.
            Arc::new(cfg.trusted_proxies.clone()),
            client_ip::forward_client_ip,
        ))
        // Stamp a Content-Security-Policy onto every response (the
        // remaining security header the edge proxy does not set for
        // bunyip-web).
        // SPEC-11.1.15: CSP sits just inside compression.
        .layer(security::csp_layer(&cfg))
        // SPEC-11.1.15: outermost layer.
        .layer(CompressionLayer::new().compress_when(compression_predicate()))
        .with_state(state);

    // SPEC-2.3.2, SPEC-11.1.19: bunyip-web runs exactly one listener, bound here.
    // SPEC-2.4.2: web listener bind
    //
    // Include both the bind address and the underlying I/O cause in the
    // panic message; a bare `.expect("bind")` would leave the operator
    // guessing which port was already in use.
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .unwrap_or_else(|e| panic!("bunyip-web: failed to bind {bind_addr}: {e}"));

    // Startup banner (the listener is already bound at this point).
    // The brand line comes from the record fetched above, and is dropped
    // when there is nothing to say. The binary name is an identifier, not
    // copy, so it stays.
    // SPEC-11.1.20: banner brand suffix comes only from the fetched record.
    let brand = branding::current();
    let brand_line = match (brand.brand_name.as_str(), brand.tagline.as_str()) {
        ("", "") => String::new(),
        (name, "") => format!("  ({name})"),
        ("", tagline) => format!("  ({tagline})"),
        (name, tagline) => format!("  ({name} · {tagline})"),
    };
    println!();
    println!("  ===================================================");
    println!("   bunyip-web{brand_line}");
    println!("   Web listening on  http://{bind_addr}");
    println!("   API backend       {}", cfg.api_url);
    println!("  ===================================================");
    println!();

    tracing::info!("bunyip-web listening on {bind_addr}");
    // `into_make_service_with_connect_info` surfaces the socket peer as
    // `ConnectInfo<SocketAddr>` so `client_ip::forward_client_ip` can
    // check whether the inbound peer is a trusted proxy before honouring its
    // forwarding headers.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .unwrap_or_else(|e| panic!("bunyip-web: serve loop on {bind_addr} ended with an error: {e}"));
    tracing::info!("bunyip-web: shutdown complete");
}

/// Resolve when a shutdown is requested: a SIGTERM from the orchestrator (what
/// `docker compose stop` sends) or an interactive Ctrl+C during local dev.
/// Axum's `with_graceful_shutdown` waits for in-flight requests to finish
/// before returning; the compose `stop_grace_period` is set wider than that so
/// the container stays up while they drain.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "bunyip-web: failed to install Ctrl+C handler");
        }
    };
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "bunyip-web: failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        () = ctrl_c => tracing::info!("bunyip-web: Ctrl+C received, draining"),
        () = terminate => tracing::info!("bunyip-web: SIGTERM received, draining"),
    }
}

/// Build the stateful route table: every `.route()` registration, the
/// admin table merge, the `/assets` nest, the favicon and the fallback.
/// Exists as its own function so a `#[test]` can rebuild the router and
/// catch a path-syntax regression (an axum-0.8 capture leftover, a
/// matchit conflict) at `cargo test` time, instead of only at process
/// start. Keep in sync with the layer / `with_state` chain in `main`.
fn build_app_router() -> Router<web::AppState> {
    use handlers::{auth_pages as ap, consent, dashboard as dash, health, onboarding};
    use skin::{content, public};

    Router::new()
        // Liveness for the e2e reachability gate and monitoring.
        // Unauthenticated, no DB.
        // SPEC-11.1.5: public marketing, docs and liveness routes.
        .route("/healthz", get(health::healthz))
        // Public / marketing
        .route("/", get(public::landing))
        .route("/pricing", get(content::pricing))
        .route("/our-story", get(content::our_story))
        .route("/roadmap", get(content::roadmap))
        .route("/terms", get(content::terms))
        .route("/privacy", get(content::privacy))
        // Public docs under /docs (docs subdomain), a temporary home until
        // the dedicated docs app matures.
        .route("/docs", get(content::docs_index))
        .route("/docs/{slug}", get(content::docs_page))
        // Public per-application documentation.
        .route("/apps/{slug}/docs", get(content::app_docs_index))
        .route("/apps/{slug}/docs/{doc_slug}", get(content::app_docs_page))
        // SPEC-11.1.6: only this route raises the default body limit, to fit attachments.
        .route(
            "/feedback",
            get(content::feedback_get)
                .post(content::feedback_post)
                .layer(
                    // Raise the default axum 2 MB body limit for this route only
                    // so file attachments fit. The cap matches the API's per-form
                    // ceiling (3 files × 5 MB + form overhead). Other routes stay
                    // on the default.
                    axum::extract::DefaultBodyLimit::max(content::FEEDBACK_BODY_LIMIT_BYTES),
                ),
        )
        // Auth
        // SPEC-11.1.7: authentication routes; logout is POST only.
        .route("/login", get(ap::login_get).post(ap::login_post))
        .route(
            "/login/2fa",
            get(ap::twofa_verify_get).post(ap::twofa_verify_post),
        )
        .route(
            "/login/approval",
            get(ap::login_approval_get).post(ap::login_approval_post),
        )
        .route("/logout", axum::routing::post(ap::logout))
        .route("/register", get(ap::register_get).post(ap::register_post))
        .route(
            "/magic-link",
            get(ap::magic_link_get).post(ap::magic_link_post),
        )
        .route(
            "/password-reset",
            get(ap::password_reset_get).post(ap::password_reset_post),
        )
        .route(
            "/password-reset/confirm",
            get(ap::password_reset_confirm_get).post(ap::password_reset_confirm_post),
        )
        .route(
            "/invite/accept",
            get(ap::invite_accept_get).post(ap::invite_accept_post),
        )
        .route("/settings/confirm-email", get(ap::confirm_email))
        .route("/settings/verify-email", get(ap::verify_email))
        // Forced post-registration onboarding (name + verified email).
        .route(
            "/onboarding",
            get(onboarding::onboarding_get).post(onboarding::onboarding_post),
        )
        // Dashboard
        // SPEC-11.1.8: signed-in application, billing and membership routes.
        .route("/dashboard", get(dash::dashboard))
        .route("/applications", get(dash::applications))
        .route("/downloads", get(dash::downloads))
        .route("/downloads/{slug}/{asset}", get(dash::download_asset))
        .route("/billing", get(dash::billing))
        .route("/checkout/success", get(dash::checkout_success))
        .route("/membership-required", get(dash::membership_required))
        .route("/membership", get(dash::membership))
        .route("/community", get(dash::community))
        // Registered unconditionally and gated inside the handler, so
        // flipping the switch needs no router rebuild. While the flag is
        // off it answers the branded 404, the same page an unrouted path
        // gets.
        // SPEC-11.1.11: registered unconditionally; the feature flag is checked in the handler.
        .route(
            "/organizations",
            get(handlers::organizations::organizations)
                .post(handlers::organizations::create_my_organization),
        )
        .route(
            "/organizations/name",
            axum::routing::put(handlers::organizations::update_my_organization),
        )
        .route(
            "/organizations/teams",
            axum::routing::post(handlers::organizations::create_team),
        )
        .route(
            "/organizations/teams/{id}",
            axum::routing::put(handlers::organizations::update_team)
                .delete(handlers::organizations::delete_team),
        )
        .route(
            "/organizations/teams/{id}/members",
            axum::routing::post(handlers::organizations::add_team_member),
        )
        .route(
            "/organizations/teams/{tid}/members/{uid}",
            axum::routing::put(handlers::organizations::update_team_member_role)
                .delete(handlers::organizations::remove_team_member),
        )
        .route(
            "/membership/subscribe",
            axum::routing::post(dash::membership_subscribe),
        )
        .route(
            "/membership/cancel",
            axum::routing::post(dash::membership_cancel),
        )
        .route(
            "/membership/cancel-now",
            axum::routing::post(dash::membership_cancel_now),
        )
        .route(
            "/membership/reactivate",
            axum::routing::post(dash::membership_reactivate),
        )
        .route(
            "/membership/billing-portal",
            axum::routing::post(dash::membership_billing_portal),
        )
        // SPEC-11.1.9: account settings routes.
        .route("/settings", get(dash::settings))
        .route(
            "/settings/profile",
            axum::routing::post(dash::settings_profile),
        )
        // Avatar upload / remove + same-origin avatar proxy.
        // SPEC-11.1.10: avatar upload needs a 3 MiB body limit; /brand, /favicon.ico and consent also live here.
        .route(
            "/settings/avatar",
            axum::routing::post(dash::settings_avatar).layer(
                // Raise the default axum 2 MB body limit so a 2 MiB image plus
                // multipart overhead fits. The API's own MAX_AVATAR_SIZE is the
                // authoritative cap.
                axum::extract::DefaultBodyLimit::max(3 * 1024 * 1024),
            ),
        )
        .route(
            "/settings/avatar/remove",
            axum::routing::post(dash::settings_avatar_remove),
        )
        .route("/me/avatar", get(dash::me_avatar))
        // Same-origin proxy for the admin-managed brand images (mark,
        // mascot, derived favicon set). Unauthenticated, like the upstream
        // endpoint: this is site chrome.
        .route("/brand/{kind}", get(branding::brand_asset))
        // OIDC consent screen (rendered when /oauth2/authorize on
        // bunyip-api detects a (user, client, scope) combination that has
        // not been consented to yet).
        .route(
            "/oauth2/consent",
            get(consent::consent_get).post(consent::consent_post),
        )
        .route("/settings/email", axum::routing::post(dash::settings_email))
        .route(
            "/settings/password",
            axum::routing::post(dash::settings_password),
        )
        .route(
            "/settings/2fa/disable",
            axum::routing::post(dash::settings_disable_2fa),
        )
        .route(
            "/settings/account/delete",
            axum::routing::post(dash::settings_delete),
        )
        .route(
            "/settings/verify-email/resend",
            axum::routing::post(dash::settings_resend_verification),
        )
        // Active sessions. The literal `revoke-others` route is
        // distinct from `{id}/revoke` (different segment count), so ordering is
        // not load-bearing here, but keep them adjacent for readability.
        .route(
            "/settings/sessions/revoke-others",
            axum::routing::post(dash::settings_revoke_other_sessions),
        )
        .route(
            "/settings/sessions/{id}/revoke",
            axum::routing::post(dash::settings_revoke_session),
        )
        // Trusted devices.
        .route(
            "/settings/trusted-devices/{id}/revoke",
            axum::routing::post(dash::settings_revoke_trusted_device),
        )
        .route(
            "/settings/2fa/setup",
            get(dash::twofa_setup_get).post(dash::twofa_setup_post),
        )
        // The code plus the setup token the password step issued.
        .route(
            "/settings/2fa/setup/confirm",
            axum::routing::post(dash::twofa_setup_confirm_post),
        )
        .route(
            "/settings/2fa/recovery-codes",
            get(dash::twofa_recovery_get).post(dash::twofa_recovery_post),
        )
        .route(
            "/settings/2fa/rekey",
            get(dash::twofa_rekey_get).post(dash::twofa_rekey_post),
        )
        .route(
            "/settings/2fa/rekey/confirm",
            axum::routing::post(dash::twofa_rekey_confirm_post),
        )
        // Admin (table lives in `routes::admin`).
        // SPEC-11.1.12: admin table lives in routes::admin.
        .merge(routes::admin::routes())
        // Static + fallback
        // SPEC-11.1.13: static assets from ./assets with an immutable Cache-Control default.
        .nest_service(
            "/assets",
            ServiceBuilder::new()
                .layer(SetResponseHeaderLayer::if_not_present(
                    CACHE_CONTROL,
                    HeaderValue::from_static(ASSET_CACHE_CONTROL),
                ))
                .service(ServeDir::new("assets")),
        )
        // Browsers probe the root /favicon.ico regardless of the
        // <link rel="icon"> tags in <head>, so serve it at the web root too
        // (ServeDir above only answers under /assets). Without this the
        // apex prod.example.com logs a 404 on every page load. The icon follows
        // the branding record, falling back to the committed file.
        .route("/favicon.ico", get(branding::favicon_ico))
        // SPEC-2.3.4, SPEC-11.1.14: an unmatched route falls through to the branded 404.
        .fallback(public::not_found)
}

#[cfg(test)]
mod router_tests {
    use super::{build_app_router, routes};

    /// Rebuild the full route table (and the admin sub-table) so an
    /// axum 0.8 `:name`-style path or a matchit conflict panics at
    /// `cargo test` time rather than only at process start. The two
    /// handler tests that caught PR #1406 did so by mounting routes
    /// incidentally; this test owns that guarantee.
    #[test]
    fn app_router_builds() {
        let _admin = routes::admin::routes();
        let _app = build_app_router();
    }
}

#[cfg(test)]
mod compression_tests {
    use super::compression_predicate;
    use axum::body::Body;
    use axum::http::{header::CONTENT_TYPE, Response};
    use tower_http::compression::Predicate;

    fn should_compress(content_type: &str) -> bool {
        let body = Body::from(vec![0u8; 4096]);
        let response = Response::builder()
            .header(CONTENT_TYPE, content_type)
            .body(body)
            .expect("valid test response");
        compression_predicate().should_compress(&response)
    }

    // SPEC-11.1.18
    /// Gzip over an already-compressed release asset buys a ratio near
    /// 1.0 and costs the forwarded `Content-Length` (and with it the
    /// browser's download progress bar), so every binary content type the
    /// download proxy relays is exempt while the text assets still compress.
    #[test]
    fn already_compressed_payloads_are_never_gzipped() {
        for exempt in [
            "application/octet-stream",
            "application/gzip",
            "application/zip",
            "application/x-tar",
            "application/x-xz",
            "font/woff2",
            "image/webp",
        ] {
            assert!(
                !should_compress(exempt),
                "{exempt} is already compressed and must cross the BFF untouched"
            );
        }
        for compressible in [
            "text/html; charset=utf-8",
            "text/css",
            "text/javascript",
            "application/json",
        ] {
            assert!(
                should_compress(compressible),
                "{compressible} is worth roughly 73 percent and must still compress"
            );
        }
    }
}
