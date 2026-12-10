//! Shared web plumbing: app state and response builders that relay `Set-Cookie`.

use std::sync::{Arc, OnceLock};

use axum::http::header::{HeaderName, HeaderValue, LOCATION, SET_COOKIE};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use maud::Markup;

use crate::api::calls;
use crate::api::types::{Application, DocumentedApp, PricingResponse, SetupStatus};
use crate::api::Api;
use crate::config::Config;
use crate::ttl_cache::TtlCache;

// SPEC-11.2.3: shared empty default for a cold applications fetch.
/// The shared empty application list every reader falls back to on a cold
/// cache failure, so that path allocates nothing new per render (matching
/// `branding::unbranded()`).
fn empty_applications() -> Arc<Vec<Application>> {
    static EMPTY: OnceLock<Arc<Vec<Application>>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(Vec::new())))
}

// SPEC-11.2.2: shared unpublished default for a cold pricing fetch.
/// The shared unpublished pricing default every reader falls back to on a cold
/// cache failure.
fn unpublished_pricing() -> Arc<PricingResponse> {
    static EMPTY: OnceLock<Arc<PricingResponse>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::new(PricingResponse::default())))
}

// SPEC-11.2.1
#[derive(Clone)]
pub struct AppState {
    pub api: Api,
    pub cfg: Arc<Config>,
    /// Short-TTL cache of the public `/v1/pricing` payload, so a
    /// public page render does not always produce an upstream call (which,
    /// per-render, tripped the rate-limit floor and 404'd `/pricing`).
    pub pricing_cache: Arc<TtlCache<PricingResponse>>,
    /// The public application list (landing page cards), on the same terms.
    pub applications_cache: Arc<TtlCache<Vec<Application>>>,
    /// The setup-status flags, which bunyip-api answers from process
    /// state without touching a table.
    pub setup_status_cache: Arc<TtlCache<SetupStatus>>,
    /// The applications carrying documentation, read by every
    /// `/docs` render for the section menu. Same terms as the other near-static
    /// payloads: it changes only when an admin publishes a page or deactivates
    /// an application.
    pub documented_apps_cache: Arc<TtlCache<Vec<DocumentedApp>>>,
    // SPEC-11.29.18
    /// The blog's newest Announcement posts for the landing page, with the
    /// feed's ETag. Read only when `BUNYIP_BLOG_URL` is set.
    pub announcements_cache: Arc<TtlCache<crate::announcements::AnnouncementFeed>>,
}

impl AppState {
    // SPEC-11.2.2
    /// The public pricing payload for the chrome, coalesced per TTL. A cold
    /// failure falls back to the unpublished default, which hides the `/pricing`
    /// links rather than offering a dead one.
    pub async fn pricing(&self) -> Arc<PricingResponse> {
        self.pricing_cache
            .get_or_fetch(|| calls::pricing(&self.api))
            .await
            .unwrap_or_else(|_| unpublished_pricing())
    }

    // SPEC-11.2.3: cookie-less fetch, so one shared slot is safe.
    /// The application list an ANONYMOUS visitor sees: the footer's Product
    /// column, and the landing page's cards for a cookie-less
    /// caller. Coalesced per TTL.
    ///
    /// Deliberately fetched WITHOUT a cookie, and safe to share across every
    /// anonymous visitor in ONE cache slot for exactly that reason: as of
    /// `/v1/applications` omits a `requires_entitlement`
    /// application entirely for an anonymous caller, so this list can never
    /// contain one and there is no per-visitor bit left for a shared slot to
    /// get wrong. It is NOT visitor-invariant in general - an entitled,
    /// signed-in caller sees more - which is why every surface that can reach
    /// a signed-in visitor (`/dashboard`, `/applications`, and the landing
    /// page via `skin::public::landing_applications`) keeps its own
    /// per-request, cookie-bearing fetch instead of reading this cache.
    pub async fn public_applications(&self) -> Arc<Vec<Application>> {
        self.applications_cache
            .get_or_fetch(|| calls::applications(&self.api, None))
            .await
            .unwrap_or_else(|_| empty_applications())
    }

    // SPEC-11.2.4: a cold failure stays an Err, never an empty menu.
    /// The applications with published documentation, coalesced per TTL
    /// `Err` only when the cache has never read the list, which
    /// the `/docs` hub renders as "could not load" (with the underlying
    /// `ApiError`'s message and request id) - never as "no
    /// application has documentation", and never as a menu of dead links.
    pub async fn documented_apps(&self) -> Result<Arc<Vec<DocumentedApp>>, crate::api::ApiError> {
        self.documented_apps_cache
            .get_or_fetch(|| calls::documented_apps(&self.api))
            .await
    }

    // SPEC-11.2.5
    /// The setup-status flags, coalesced per TTL. `None` only when the cache has
    /// never read them, so each caller applies its own documented fallback.
    ///
    /// Returned by value rather than as an `Arc`: the payload is three bools,
    /// so an `Arc` clone (refcount bump plus a pointer chase) reads worse than
    /// cloning the struct itself.
    pub async fn setup_status(&self) -> Option<SetupStatus> {
        self.setup_status_cache
            .get_or_fetch(|| crate::api::auth::setup_status(&self.api))
            .await
            .ok()
            .map(|s| (*s).clone())
    }

    // SPEC-11.2.6: unreadable status assumes payment is configured, with a warn log.
    /// Whether the subscribe CTA is live. An unreadable setup status
    /// defaults to "payment configured", so a working Stripe account is never
    /// hidden behind a disabled button, but it says so first.
    pub async fn stripe_enabled(&self) -> bool {
        match self.setup_status().await {
            Some(s) => s.stripe_enabled,
            None => {
                tracing::warn!(
                    endpoint = "/v1/auth/setup/status",
                    "assuming payment is configured; the subscribe CTA stays live"
                );
                true
            }
        }
    }
}

// SPEC-11.2.9, SPEC-11.2.10, SPEC-2.3.3: relays each Set-Cookie to the browser as its own header.
fn attach_cookies(resp: &mut Response, cookies: &[String]) {
    for c in cookies {
        match HeaderValue::from_str(c) {
            Ok(v) => {
                resp.headers_mut().append(SET_COOKIE, v);
            }
            // A Set-Cookie that fails HeaderValue
            // validation used to vanish silently, so an invalid cookie
            // left no trace. Log the cookie's name (first segment up to
            // `=`) at warn; the value is deliberately not logged.
            Err(e) => {
                let name = c.split('=').next().unwrap_or("").trim();
                tracing::warn!(
                    error = %e,
                    cookie_name = %name,
                    "attach_cookies: dropped a Set-Cookie with an invalid header value",
                );
            }
        }
    }
}

// SPEC-11.2.9
/// 200 HTML response.
pub fn html(markup: Markup) -> Response {
    Html(markup.into_string()).into_response()
}

// SPEC-11.2.9
/// HTML response with an explicit status (e.g. 404 for the not-found fallback,
/// The fallback page must carry a real 404, not a soft-404 200).
pub fn html_status(markup: Markup, status: StatusCode) -> Response {
    let mut resp = Html(markup.into_string()).into_response();
    *resp.status_mut() = status;
    resp
}

// SPEC-11.2.9, SPEC-2.3.3
/// 200 HTML response that also relays refreshed cookies.
pub fn html_cookies(markup: Markup, cookies: &[String]) -> Response {
    let mut resp = Html(markup.into_string()).into_response();
    attach_cookies(&mut resp, cookies);
    resp
}

// SPEC-11.2.9, SPEC-2.3.3
/// A bare status response that relays refreshed cookies. For
/// fetch-driven endpoints that must not redirect (a redirect would reload and
/// scroll the page), the client only reads `response.ok`.
pub fn status_cookies(status: StatusCode, cookies: &[String]) -> Response {
    let mut resp = status.into_response();
    attach_cookies(&mut resp, cookies);
    resp
}

// SPEC-11.2.10, SPEC-11.2.11
/// 303 redirect (so a POST -> GET after form submit).
pub fn redirect(path: &str) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    let value = match HeaderValue::from_str(path) {
        Ok(v) => v,
        // A path that fails HeaderValue validation used to
        // fall back to `/` silently, so an invalid target left no trace.
        // Log the attempted path at warn; the response still redirects
        // to `/` so the browser is not left on a broken redirect.
        Err(e) => {
            tracing::warn!(
                error = %e,
                path = %path,
                "redirect: path is not a valid Location header; falling back to `/`",
            );
            HeaderValue::from_static("/")
        }
    };
    resp.headers_mut().insert(LOCATION, value);
    resp
}

// SPEC-11.2.10, SPEC-2.3.3
/// 303 redirect that relays cookies (login/logout).
pub fn redirect_cookies(path: &str, cookies: &[String]) -> Response {
    let mut resp = redirect(path);
    attach_cookies(&mut resp, cookies);
    resp
}

// An htmx partial-swap endpoint always answers 200 (it re-renders
// the current state whether the underlying API call succeeded or not), so the
// `?toast_ok=`/`?toast_err=` redirect convention the full-navigation handlers
// use has nothing to attach to here. An `HX-Trigger` response header carries
// the same success/failure message to the client instead: htmx fires a
// `bunyip-toast` event on the triggering element (bubbling to `<body>`, where
// app.js listens) with the JSON value as `event.detail`.
/// Attaches an `HX-Trigger: {"bunyip-toast": {...}}` header so a partial-swap
/// response can surface a toast the same way a full-navigation redirect does.
pub fn with_toast(mut resp: Response, kind: &str, message: &str) -> Response {
    let payload =
        serde_json::json!({ "bunyip-toast": { "kind": kind, "message": message } }).to_string();
    match HeaderValue::from_str(&payload) {
        Ok(v) => {
            resp.headers_mut()
                .insert(HeaderName::from_static("hx-trigger"), v);
        }
        // A message with a byte HeaderValue rejects (a stray control
        // character) would otherwise vanish silently; log it instead of
        // leaving the user with an unexplained missing toast.
        Err(e) => {
            tracing::warn!(
                error = %e,
                "with_toast: dropped an HX-Trigger header with an invalid value",
            );
        }
    }
    resp
}

#[cfg(test)]
mod toast_tests {
    use axum::http::StatusCode;
    use maud::html;

    use super::{html_cookies, with_toast};

    fn trigger_header(resp: &axum::response::Response) -> serde_json::Value {
        let raw = resp
            .headers()
            .get("hx-trigger")
            .expect("with_toast sets HX-Trigger")
            .to_str()
            .expect("the header is valid ASCII");
        serde_json::from_str(raw).expect("the header is a JSON object")
    }

    // A succeeding call surfaces a success message.
    #[test]
    fn with_toast_carries_a_success_message() {
        let resp = with_toast(html_cookies(html! { "ok" }, &[]), "success", "Team created");
        assert_eq!(resp.status(), StatusCode::OK);
        let payload = trigger_header(&resp);
        assert_eq!(payload["bunyip-toast"]["kind"], "success");
        assert_eq!(payload["bunyip-toast"]["message"], "Team created");
    }

    // A failing call surfaces an error message naming the
    // action that failed, and the message survives JSON escaping intact.
    #[test]
    fn with_toast_carries_an_error_message() {
        let resp = with_toast(
            html_cookies(html! { "ok" }, &[]),
            "error",
            "Could not create team: \"Platform\" already exists",
        );
        let payload = trigger_header(&resp);
        assert_eq!(payload["bunyip-toast"]["kind"], "error");
        assert_eq!(
            payload["bunyip-toast"]["message"],
            "Could not create team: \"Platform\" already exists"
        );
    }
}

#[cfg(test)]
mod chrome_fetch_guards {
    /// The BFF sources that render chrome (public shell) or read the
    /// setup-status flags, scanned below. Comment lines are dropped before
    /// matching, so the prose in these files can still name the call sites.
    const SOURCES: &[(&str, &str)] = &[
        ("handlers/mod.rs", include_str!("handlers/mod.rs")),
        (
            "handlers/auth_pages.rs",
            include_str!("handlers/auth_pages.rs"),
        ),
        (
            "handlers/dashboard.rs",
            include_str!("handlers/dashboard.rs"),
        ),
        ("skin/content.rs", include_str!("skin/content.rs")),
        ("skin/public.rs", include_str!("skin/public.rs")),
    ];

    /// Lines of `src` that mention `needle`, ignoring comments and everything
    /// from the file's first test module on.
    fn hits<'a>(src: &'a str, needle: &str) -> Vec<&'a str> {
        src.split("#[cfg(test)]")
            .next()
            .expect("split yields a head")
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .filter(|l| l.contains(needle))
            .collect()
    }

    // SPEC-11.2.7
    /// Every read of the three near-static payloads goes through
    /// `AppState`'s TTL caches. A direct per-render fetch is what made normal
    /// browsing exhaust the rate-limit floor, and each one that came back had
    /// swallowed its error into an empty list or an unpublished payload.
    ///
    /// The one exception is deliberate and narrow: `/dashboard` and
    /// `/applications` read the per-user `is_accessible` bit, so they keep a
    /// cookie-bearing fetch that must NOT be shared across visitors.
    /// `skin/public.rs` joins them - a signed-in landing-page
    /// visitor's list must include an entitled `requires_entitlement`
    /// application the shared anonymous cache can never contain.
    #[test]
    fn every_chrome_payload_read_goes_through_the_cache() {
        const APPLICATIONS_CACHE_EXEMPT: &[&str] = &["handlers/dashboard.rs", "skin/public.rs"];
        for (name, src) in SOURCES {
            for needle in [
                "auth_api::setup_status(",
                "api::auth::setup_status(",
                "calls::pricing(",
            ] {
                assert!(
                    hits(src, needle).is_empty(),
                    "{name} fetches {needle} directly; use the AppState TTL cache"
                );
            }
            if !APPLICATIONS_CACHE_EXEMPT.contains(name) {
                assert!(
                    hits(src, "calls::applications(").is_empty(),
                    "{name} fetches the application list per render; use st.public_applications()"
                );
            }
        }
    }

    // SPEC-11.2.8
    /// The handlers that issue several independent upstream calls
    /// issue them concurrently. Serial awaits made a page cost the SUM of its
    /// fetch latencies; `join!` (never `try_join!`, which would collapse the
    /// per-fetch fallbacks into all-or-nothing) makes it the slowest one.
    #[test]
    fn post_guard_fetches_run_concurrently() {
        const FANOUT: &[(&str, &str, &str)] = &[
            // `public_ctx` used to be a two-fetch fan-out
            // (pricing + applications). The application list moved onto
            // the landing handler alone, so `public_ctx` now serves a
            // single upstream call and no `tokio::join!` is required.
            // The landing handler takes its place here as the two-fetch
            // fan-out: it joins `public_ctx` with `st.public_applications()`.
            (
                "skin/public.rs",
                include_str!("skin/public.rs"),
                "pub async fn landing(",
            ),
            (
                "handlers/dashboard.rs",
                include_str!("handlers/dashboard.rs"),
                "pub async fn dashboard(",
            ),
            (
                "handlers/dashboard.rs",
                include_str!("handlers/dashboard.rs"),
                "pub async fn applications(",
            ),
            (
                "handlers/dashboard.rs",
                include_str!("handlers/dashboard.rs"),
                "pub async fn membership(",
            ),
            (
                "handlers/dashboard.rs",
                include_str!("handlers/dashboard.rs"),
                "pub async fn settings(",
            ),
        ];
        for (name, src, signature) in FANOUT {
            let start = src
                .find(signature)
                .unwrap_or_else(|| panic!("{name} no longer defines {signature}"));
            let body = &src[start + signature.len()..];
            let end = body.find("\npub async fn ").unwrap_or(body.len());
            let body = &body[..end];
            assert!(
                body.contains("tokio::join!"),
                "{name} {signature} awaits its independent fetches serially"
            );
            assert!(
                !body.contains("tokio::try_join!"),
                "{name} {signature} uses try_join!, which drops the per-fetch fallbacks"
            );
        }
    }
}
