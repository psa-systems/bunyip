//! Request access logging attributed to the external client IP.
//!
//! actix's `Logger::default()` logs `%a`, the immediate socket peer. Behind
//! Traefik that is the proxy's internal IP, so every request line was
//! attributed to the reverse proxy rather than the client that made the
//! request. This builds a `Logger` whose client field is resolved by
//! [`extract_client_ip`], which honours the proxy's `X-Forwarded-For` (and
//! `X-Real-IP`) header ONLY when the peer is a configured trusted proxy
//! (`TRUSTED_PROXY_CIDR`) - the same trusted resolution the rate-limit records
//! already use, so log lines and rate-limit entries point at the same external
//! client.

use actix_web::dev::ServiceRequest;
use actix_web::middleware::Logger;

use crate::middleware::extract_client_ip;

// SPEC-9.14.1, SPEC-9.14.2
/// Render the external client IP for an access-log line, falling back to `-`
/// (the common-log-format empty field) when it cannot be determined.
fn client_ip_field(req: &ServiceRequest) -> String {
    extract_client_ip(req.request())
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "-".to_string())
}

/// Internal pollers that make up ~89% of staging access-log volume on their
/// own. The access log is INFO-level, so a `RUST_LOG` filter cannot drop these
/// without dropping every access line; `Logger::exclude` suppresses only the
/// named paths while leaving real traffic untouched. A 5xx on an excluded
/// path still surfaces: `tracing_actix_web` emits an ERROR for the request,
/// and bunyip-web's BFF logs a failed branding / feature-flag refresh at WARN
/// (`branding.rs`, `feature_flags.rs`).
pub const EXCLUDED_POLLER_PATHS: &[&str] = &[
    "/health",
    "/v1/health",
    "/v1/auth/setup/status",
    "/v1/branding",
];

// SPEC-9.14.1
/// A request access `Logger` that logs the trusted external client IP in place
/// of the socket peer (`%a`). Otherwise it mirrors actix's default format:
/// request line, status, response size, referer, user-agent, and time taken.
pub fn access_logger() -> Logger {
    let mut logger =
        Logger::new("%{client_ip}xi \"%r\" %s %b \"%{Referer}i\" \"%{User-Agent}i\" %T")
            .custom_request_replace("client_ip", client_ip_field);
    for path in EXCLUDED_POLLER_PATHS {
        logger = logger.exclude(*path);
    }
    logger
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::{call_service, init_service, TestRequest};
    use actix_web::{web, App, HttpResponse};
    use log::{Level, LevelFilter, Log, Metadata, Record};
    use std::sync::{Mutex, OnceLock};

    /// Without a `Config` in app data no proxy is trusted, so a forged
    /// `X-Forwarded-For` is ignored and the access-log field is the socket peer.
    /// This proves the log field never trusts a spoofed header by default; the
    /// trusted-proxy resolution itself is unit-tested in
    /// `bunyip_domain::middleware::auth`.
    #[test]
    fn access_log_field_ignores_spoofed_xff_without_trusted_proxy_config() {
        let req = TestRequest::default()
            .peer_addr("198.51.100.9:5555".parse().unwrap())
            .insert_header(("X-Forwarded-For", "203.0.113.7"))
            .to_srv_request();
        assert_eq!(client_ip_field(&req), "198.51.100.9");
    }

    /// When the peer address is unavailable the field renders as `-` rather
    /// than panicking or emitting an empty token.
    #[test]
    fn access_log_field_renders_dash_when_peer_unknown() {
        let req = TestRequest::default().to_srv_request();
        assert_eq!(client_ip_field(&req), "-");
    }

    struct CaptureLogger(Mutex<Vec<String>>);

    impl Log for CaptureLogger {
        fn enabled(&self, _: &Metadata) -> bool {
            true
        }
        fn log(&self, record: &Record) {
            if record.level() <= Level::Info && record.target() == "actix_web::middleware::logger" {
                self.0.lock().unwrap().push(record.args().to_string());
            }
        }
        fn flush(&self) {}
    }

    fn capture() -> &'static CaptureLogger {
        static LOGGER: OnceLock<&'static CaptureLogger> = OnceLock::new();
        LOGGER.get_or_init(|| {
            let boxed: &'static CaptureLogger =
                Box::leak(Box::new(CaptureLogger(Mutex::new(Vec::new()))));
            let _ = log::set_logger(boxed);
            log::set_max_level(LevelFilter::Info);
            boxed
        })
    }

    /// The access logger must suppress every poller path listed in
    /// [`EXCLUDED_POLLER_PATHS`] and still emit one access-log event for any
    /// other path (e.g. `/v1/pricing`), proving the `.exclude(...)` wiring is
    /// in effect.
    #[actix_web::test]
    async fn excluded_paths_emit_no_access_log_event_but_others_do() {
        let logger = capture();
        logger.0.lock().unwrap().clear();

        let app = init_service(
            App::new()
                .wrap(access_logger())
                .route(
                    "/health",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                )
                .route(
                    "/v1/health",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                )
                .route(
                    "/v1/auth/setup/status",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                )
                .route(
                    "/v1/branding",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                )
                .route(
                    "/v1/pricing",
                    web::get().to(|| async { HttpResponse::Ok().finish() }),
                ),
        )
        .await;

        for path in EXCLUDED_POLLER_PATHS {
            let req = TestRequest::get().uri(path).to_request();
            let _ = call_service(&app, req).await;
        }
        let req = TestRequest::get().uri("/v1/pricing").to_request();
        let _ = call_service(&app, req).await;

        let records = logger.0.lock().unwrap();
        let pricing_lines: Vec<_> = records
            .iter()
            .filter(|l| l.contains("/v1/pricing"))
            .collect();
        let excluded_lines: Vec<_> = records
            .iter()
            .filter(|l| {
                EXCLUDED_POLLER_PATHS
                    .iter()
                    .any(|p| l.contains(&format!("\"GET {} HTTP", p)))
            })
            .collect();
        assert_eq!(
            excluded_lines.len(),
            0,
            "expected no access-log events for excluded paths, got: {excluded_lines:?}",
        );
        assert!(
            !pricing_lines.is_empty(),
            "expected at least one access-log event for /v1/pricing, got records: {records:?}",
        );
    }
}
