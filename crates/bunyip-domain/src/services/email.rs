//! Email service with Lettre and Tera templates

use chrono::{DateTime, Datelike, Utc};
use lettre::{
    message::header::ContentType, message::Mailbox, transport::smtp::authentication::Credentials,
    Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
// Lower-level SMTP client pieces for the "Test connection" probe,
// which drives the handshake by hand (connect -> TLS -> AUTH -> QUIT) so it can
// report the specific stage that failed instead of a generic send error.
use lettre::transport::smtp::authentication::Mechanism;
use lettre::transport::smtp::client::{AsyncSmtpConnection, TlsParameters};
// Re-exported so a consumer driving `EmailService::new_capturing` in a test
// reads the captured messages without taking a lettre dependency of its own.
pub use lettre::transport::stub::AsyncStubTransport;
use std::time::Duration;
use tera::{Context, Tera};

use crate::config::{EmailConfig, SmtpFallbackConfig, SmtpTls};
use crate::errors::AppError;
use crate::models::Feedback;
use dunite_mailer::SuppressionList;

/// Domain part of an email address, for log fields that must not carry a full
/// recipient address (container logs are shipped and retained with less care
/// than the database). Falls back to the whole string when there is no `@`.
/// The symbol a Stripe currency code renders as in email copy.
/// Stripe currency codes are lowercase ISO-4217. An unknown code falls back
/// to the uppercase code itself so an exotic currency reads `CHF 12.50`
/// rather than `$12.50`.
pub fn currency_symbol(code: &str) -> String {
    match code.to_ascii_lowercase().as_str() {
        "usd" | "cad" | "aud" | "nzd" => "$".to_string(),
        "eur" => "\u{20AC}".to_string(),
        "gbp" => "\u{00A3}".to_string(),
        "jpy" => "\u{00A5}".to_string(),
        other => format!("{} ", other.to_uppercase()),
    }
}

pub fn email_domain(addr: &str) -> &str {
    addr.rsplit_once('@').map(|(_, d)| d).unwrap_or(addr)
}

/// Build the password-reset-confirm URL for a raw token. The one call site
/// both the reset email and the break-glass CLI (`bunyip-api/src/break_glass.rs`)
/// use, so the two cannot diverge onto different paths again.
pub fn password_reset_confirm_url(base_url: &str, token: &str) -> String {
    format!(
        "{}/password-reset/confirm?token={}",
        base_url.trim_end_matches('/'),
        token
    )
}

/// Where a built message is handed off.
///
/// `Smtp` is the real relay. `Stub` records the message instead of connecting,
/// so the mailer-relay path is provable end to end without an SMTP
/// server; it is reachable only through [`EmailService::new_capturing`], which
/// nothing in either binary calls.
#[derive(Clone)]
enum MailTransport {
    Smtp(Box<AsyncSmtpTransport<Tokio1Executor>>),
    Stub(AsyncStubTransport),
}

impl MailTransport {
    /// Hand `message` to the transport. Both arms map a transport failure to the
    /// same error, so no caller can tell a stub apart by its error shape.
    ///
    /// Every failure names the non-secret config of the transport
    /// that attempted it (host, port, TLS mode, username, EHLO name), so a relay
    /// rejection such as `500 5.5.6 Invalid challenge` says which relay and
    /// which credential it came from instead of arriving as a bare lettre
    /// string. `smtp_password` is never formatted in. Taking `config` here
    /// rather than at each call site is what makes the context unskippable: a
    /// new send site cannot compile without passing it.
    // SPEC-8.18.3
    async fn send(&self, config: &EmailConfig, message: Message) -> Result<(), AppError> {
        let sent = match self {
            MailTransport::Smtp(t) => t.send(message).await.map(|_| ()).map_err(|e| e.to_string()),
            MailTransport::Stub(t) => t.send(message).await.map_err(|e| e.to_string()),
        };
        sent.map_err(|e| {
            AppError::internal(format!(
                "Email send error (relay={}:{}, tls={:?}, user={}, ehlo={}): {}",
                config.smtp_host,
                config.smtp_port,
                config.smtp_tls,
                config.smtp_username,
                config.ehlo_name(),
                e
            ))
        })
    }
}

/// Reloadable SMTP transport + config, swapped on admin update.
///
/// Carries an optional secondary (fallback) transport set at boot
/// from `SMTP_FALLBACK_*` env vars. The primary is reloaded on admin update;
/// the fallback is NOT (it is an operator-only outage knob, not an admin
/// surface), so an admin save of the email settings leaves it untouched.
struct EmailRuntime {
    transport: Option<MailTransport>,
    fallback: Option<MailTransport>,
    config: EmailConfig,
    /// Non-secret snapshot of the fallback's config, for error messages. The
    /// password lives inside the built `MailTransport` only.
    fallback_summary: Option<FallbackSummary>,
}

/// Non-secret fallback-transport metadata used by `deliver` to
/// name which relay rescued (or failed to rescue) a primary send. Never
/// carries the password.
#[derive(Debug, Clone)]
struct FallbackSummary {
    host: String,
    port: u16,
    tls: SmtpTls,
    username: String,
    ehlo: String,
}

impl FallbackSummary {
    fn from_config(cfg: &SmtpFallbackConfig) -> Self {
        let ehlo = cfg
            .smtp_ehlo_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cfg.smtp_host.clone());
        Self {
            host: cfg.smtp_host.clone(),
            port: cfg.smtp_port,
            tls: cfg.smtp_tls.clone(),
            username: cfg.smtp_username.clone(),
            ehlo,
        }
    }

    /// Build an `EmailConfig` whose transport-shaped fields reflect this
    /// fallback, so `MailTransport::send`'s error context names the
    /// fallback relay (not the primary). The non-transport fields (from_name,
    /// from_email, templates, etc.) come from the primary unchanged: the
    /// fallback does not change the identity the message is sent as, only the
    /// pipe it goes through.
    fn as_email_config_overlay(&self, primary: &EmailConfig) -> EmailConfig {
        let mut overlay = primary.clone();
        overlay.smtp_host = self.host.clone();
        overlay.smtp_port = self.port;
        overlay.smtp_tls = self.tls.clone();
        overlay.smtp_username = self.username.clone();
        overlay.smtp_ehlo_name = Some(self.ehlo.clone());
        overlay
    }
}

/// Which stage of the SMTP handshake a `test_connection` probe
/// reached before it failed. Lets the admin UI say *what* is wrong (the host,
/// the TLS layer, or the credentials) instead of a single generic error, which
/// is the whole point of the Test connection button: an earlier incident was a rotated
/// password that silently broke delivery, and only the Auth stage names that.
// SPEC-8.19.9
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpTestStage {
    /// TCP reach to `host:port` (host unreachable / connection refused / DNS).
    Connect,
    /// TLS negotiation: the implicit wrapper, or the STARTTLS upgrade.
    Tls,
    /// SMTP AUTH: the username/password was rejected by the relay.
    Auth,
}

impl SmtpTestStage {
    /// Stable machine-readable slug for the wire response / logs.
    pub fn as_str(self) -> &'static str {
        match self {
            SmtpTestStage::Connect => "connect",
            SmtpTestStage::Tls => "tls",
            SmtpTestStage::Auth => "auth",
        }
    }
}

/// A failed SMTP connection test - the stage that failed plus an
/// admin-facing reason. `Ok(())` from `test_connection` means connect + TLS +
/// (when a username is set) authentication all succeeded.
#[derive(Debug, Clone)]
pub struct SmtpTestError {
    pub stage: SmtpTestStage,
    pub message: String,
}

/// RFC 2606 / RFC 6761 reserved recipient check.
///
/// `true` when the recipient's domain is, or ends in, `.test`, `.invalid`,
/// `.example` or `.localhost`, or is exactly `example.com`, `example.net`,
/// `example.org`. Match is case-insensitive on the part after the last `@`,
/// after trimming one trailing dot.
///
/// `false` for a malformed address (no `@`, empty domain): malformed is a
/// different failure mode, left for lettre to surface as a validation error
/// on the parse step. This predicate narrowly answers "is the domain in the
/// reserved-TLD set".
///
/// Called before every transport handoff in this crate so seed and E2E
/// addresses (`ada.lovelace@demo.example.test`, `x@example.invalid`,
/// `@example.*`) never reach SMTP: the reserved-TLD RFCs guarantee no DNS
/// resolver returns MX records for them, so handing one to a relay produces
/// a bounce every time.
// SPEC-8.18.5
pub fn is_reserved_recipient(address: &str) -> bool {
    let Some((_, domain)) = address.rsplit_once('@') else {
        return false;
    };
    let normalised = domain.trim_end_matches('.').to_ascii_lowercase();
    if normalised.is_empty() {
        return false;
    }
    const RESERVED_TLDS: &[&str] = &[".test", ".invalid", ".example", ".localhost"];
    if RESERVED_TLDS
        .iter()
        .any(|tld| normalised == tld[1..] || normalised.ends_with(tld))
    {
        return true;
    }
    const RESERVED_SLDS: &[&str] = &["example.com", "example.net", "example.org"];
    RESERVED_SLDS.iter().any(|s| normalised == *s)
}

/// Email service for sending transactional emails
pub struct EmailService {
    /// Reloadable SMTP transport + config, swapped on admin update.
    runtime: std::sync::RwLock<EmailRuntime>,
    /// Template engine (immutable; unaffected by config reloads).
    templates: Tera,
    /// The admin-managed branding record. Every subject and the
    /// `app_name` template value read the product name from here rather than
    /// from the `APP_NAME` baked into `EmailConfig` at construction, so an
    /// admin rename reaches the next email without a restart. `None` before
    /// `main` attaches it (and in the dev/test constructors), where the
    /// `EmailConfig` value stands.
    branding: std::sync::RwLock<Option<std::sync::Arc<crate::models::BrandingCache>>>,
    /// The shared `mailer_suppressions` list, consulted by
    /// [`Self::send_email`] and [`Self::send_support_reply`] before every
    /// send so a bounce/complaint recipient stops receiving mail through
    /// every path, not only the mailer relay (which already checked it
    /// upstream via [`crate::services::MailerRelay`]). `None` before `main`
    /// attaches it (and in the dev/test constructors), where nothing is
    /// suppressed.
    suppression: std::sync::RwLock<Option<std::sync::Arc<dyn SuppressionList>>>,
}

/// Path under `base_url` that `bunyip-web` mounts the member's membership and
/// payment controls at (`bunyip-web/src/main.rs::.route("/membership", ...)`).
/// Shared by every billing email so the two senders cannot drift apart again
/// or point at a path the web app does not mount.
const MEMBERSHIP_PATH: &str = "/membership";

impl EmailService {
    /// Build the fallback transport from `SMTP_FALLBACK_*`.
    /// Shape mirrors `build_transport` for the primary; the fallback has no
    /// `enabled` gate (if the operator set one, they want it live) and
    /// defaults its EHLO name to its own host.
    fn build_fallback_transport(cfg: &SmtpFallbackConfig) -> Result<MailTransport, AppError> {
        let creds = Credentials::new(cfg.smtp_username.clone(), cfg.smtp_password.clone());
        let hello_name = cfg
            .smtp_ehlo_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cfg.smtp_host.clone());
        let hello = lettre::transport::smtp::extension::ClientId::Domain(hello_name);
        let transport = match cfg.smtp_tls {
            SmtpTls::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.smtp_host)
                .map_err(|e| AppError::internal(format!("SMTP fallback connection error: {e}")))?
                .port(cfg.smtp_port)
                .credentials(creds)
                .hello_name(hello)
                .tls(lettre::transport::smtp::client::Tls::Wrapper(
                    lettre::transport::smtp::client::TlsParameters::new(cfg.smtp_host.clone())
                        .map_err(|e| AppError::internal(format!("TLS fallback error: {e}")))?,
                ))
                .build(),
            // `relay()` opens implicit TLS (the submissions port). `starttls_relay()`
            // starts plaintext, issues EHLO, then issues STARTTLS: the sequence
            // SPEC-8.18.1 asks for on port 587 / 25. The previous call to `relay()`
            // meant a port-587 STARTTLS configuration opened a TLS handshake
            // against a plaintext greeting and every mail failed.
            SmtpTls::Starttls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.smtp_host)
                    .map_err(|e| {
                        AppError::internal(format!("SMTP fallback connection error: {e}"))
                    })?
                    .port(cfg.smtp_port)
                    .credentials(creds)
                    .hello_name(hello)
                    .build()
            }
        };
        tracing::info!(
            host = %cfg.smtp_host,
            port = cfg.smtp_port,
            tls = ?cfg.smtp_tls,
            "SMTP fallback transport built"
        );
        Ok(MailTransport::Smtp(Box::new(transport)))
    }

    /// Build the SMTP transport from config, or `None` when email is disabled.
    ///
    /// Host/port/tls/credentials are baked into the transport at build time, so
    /// this is reused by both `new()` and `reload()` to (re)construct it.
    // SPEC-8.18.1
    fn build_transport(config: &EmailConfig) -> Result<Option<MailTransport>, AppError> {
        if !config.enabled {
            return Ok(None);
        }

        let creds = Credentials::new(config.smtp_username.clone(), config.smtp_password.clone());

        // Announce the operator-controlled name, not lettre's
        // default (the OS hostname = the container id). Logged here so the
        // operator sees it on start and on every reload without reading the
        // relay's log.
        let hello = config.ehlo_name();
        tracing::info!(ehlo_name = %hello, "SMTP transport built");

        let transport = match config.smtp_tls {
            SmtpTls::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(&config.smtp_host)
                .map_err(|e| AppError::internal(format!("SMTP connection error: {}", e)))?
                .port(config.smtp_port)
                .credentials(creds)
                .hello_name(hello)
                .tls(lettre::transport::smtp::client::Tls::Wrapper(
                    lettre::transport::smtp::client::TlsParameters::new(config.smtp_host.clone())
                        .map_err(|e| AppError::internal(format!("TLS error: {}", e)))?,
                ))
                .build(),
            // `relay()` opens implicit TLS. `starttls_relay()` starts plaintext,
            // issues EHLO, then issues STARTTLS: the SPEC-8.18.1 upgrade path.
            // Using `relay()` here meant a port-587 STARTTLS configuration
            // opened a TLS handshake against a plaintext greeting and every
            // mail failed, and the connection test still passed because that
            // probe handles the stages by hand.
            SmtpTls::Starttls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.smtp_host)
                    .map_err(|e| AppError::internal(format!("SMTP connection error: {}", e)))?
                    .port(config.smtp_port)
                    .credentials(creds)
                    .hello_name(hello)
                    .build()
            }
        };

        Ok(Some(MailTransport::Smtp(Box::new(transport))))
    }

    /// Verify SMTP settings by opening a real connection,
    /// negotiating TLS, and authenticating, WITHOUT sending a message (it
    /// issues QUIT after AUTH). Returns the specific [`SmtpTestStage`] that
    /// failed so the admin can tell a bad host from bad TLS from a rejected
    /// password - the failure that earlier incident hit, where a rotated password broke
    /// delivery while everything still "looked" configured.
    ///
    /// Callers pass the currently *saved* config; no mail is delivered to any
    /// recipient. `config.enabled` is intentionally ignored: the point is to
    /// validate the credentials even before (or while) sending is switched on.
    // SPEC-8.19.8, SPEC-8.19.9, SPEC-8.19.10: probe only: no message is sent
    pub async fn test_connection(config: &EmailConfig) -> Result<(), SmtpTestError> {
        // Bound every network step so an unresponsive relay cannot hang the
        // request (and, with the endpoint's rate limit, cannot be used to tie
        // up connections against a third-party host).
        const TIMEOUT: Duration = Duration::from_secs(10);

        let host = config.smtp_host.trim();
        if host.is_empty() {
            return Err(SmtpTestError {
                stage: SmtpTestStage::Connect,
                message: "SMTP host is not configured.".to_string(),
            });
        }

        // Stage 1: plain TCP reach, done first even for implicit TLS. A combined
        // connect+TLS call would surface an unreachable host and a TLS handshake
        // failure through the same error; probing the socket first lets us
        // report "connection failure" distinctly from "TLS negotiation failed".
        match tokio::time::timeout(
            TIMEOUT,
            tokio::net::TcpStream::connect((host, config.smtp_port)),
        )
        .await
        {
            Err(_) => {
                return Err(SmtpTestError {
                    stage: SmtpTestStage::Connect,
                    message: format!("Timed out connecting to {host}:{}.", config.smtp_port),
                })
            }
            Ok(Err(e)) => {
                return Err(SmtpTestError {
                    stage: SmtpTestStage::Connect,
                    message: format!("Could not connect to {host}:{}: {e}", config.smtp_port),
                })
            }
            Ok(Ok(stream)) => drop(stream),
        }

        let hello = config.ehlo_name();
        let tls_params = TlsParameters::new(host.to_string()).map_err(|e| SmtpTestError {
            stage: SmtpTestStage::Tls,
            message: format!("Could not build TLS parameters for {host}: {e}"),
        })?;

        // Stage 2: establish the SMTP connection with TLS. Implicit TLS wraps
        // the socket during connect; STARTTLS connects plaintext then upgrades.
        // Because the TCP reach already succeeded above, a failure here is a TLS
        // problem (implicit) or a greeting/STARTTLS problem (explicit). lettre's
        // own `conn_timeout` arg only bounds the TCP connect inside
        // `connect_tokio1`, so a relay that accepts the TCP and never sends the
        // 220 greeting is bounded by the outer `tokio::time::timeout` here.
        let mut conn = match config.smtp_tls {
            SmtpTls::Implicit => {
                let tls_res = tokio::time::timeout(
                    TIMEOUT,
                    AsyncSmtpConnection::connect_tokio1(
                        (host, config.smtp_port),
                        Some(TIMEOUT),
                        &hello,
                        Some(tls_params),
                        None,
                    ),
                )
                .await
                .map_err(|_| SmtpTestError {
                    stage: SmtpTestStage::Tls,
                    message: format!(
                        "Timed out negotiating TLS with {host}:{} (relay silent past the \
                         {}-second probe budget).",
                        config.smtp_port,
                        TIMEOUT.as_secs(),
                    ),
                })?;
                tls_res.map_err(|e| SmtpTestError {
                    stage: SmtpTestStage::Tls,
                    message: format!("TLS negotiation failed: {e}"),
                })?
            }
            SmtpTls::Starttls => {
                let greet_res = tokio::time::timeout(
                    TIMEOUT,
                    AsyncSmtpConnection::connect_tokio1(
                        (host, config.smtp_port),
                        Some(TIMEOUT),
                        &hello,
                        None,
                        None,
                    ),
                )
                .await
                .map_err(|_| SmtpTestError {
                    stage: SmtpTestStage::Connect,
                    message: format!(
                        "Timed out waiting for the SMTP greeting from {host}:{} (relay silent \
                         past the {}-second probe budget).",
                        config.smtp_port,
                        TIMEOUT.as_secs(),
                    ),
                })?;
                let mut conn = greet_res.map_err(|e| SmtpTestError {
                    stage: SmtpTestStage::Connect,
                    message: format!("SMTP greeting failed: {e}"),
                })?;
                tokio::time::timeout(TIMEOUT, conn.starttls(tls_params, &hello))
                    .await
                    .map_err(|_| SmtpTestError {
                        stage: SmtpTestStage::Tls,
                        message: format!(
                            "Timed out upgrading to STARTTLS on {host}:{} (relay silent past \
                             the {}-second probe budget).",
                            config.smtp_port,
                            TIMEOUT.as_secs(),
                        ),
                    })?
                    .map_err(|e| SmtpTestError {
                        stage: SmtpTestStage::Tls,
                        message: format!("STARTTLS negotiation failed: {e}"),
                    })?;
                conn
            }
        };

        // Stage 3: authenticate, only when a username is configured (an open
        // relay has none). This is the check that catches the rotated/rejected
        // password. No message is sent - QUIT closes the session either way.
        let auth = if config.smtp_username.is_empty() {
            Ok(())
        } else {
            match tokio::time::timeout(
                TIMEOUT,
                Self::authenticate(&mut conn, &config.smtp_username, &config.smtp_password),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(SmtpTestError {
                    stage: SmtpTestStage::Auth,
                    message: format!(
                        "Timed out authenticating with {host}:{} (relay silent past the \
                         {}-second probe budget).",
                        config.smtp_port,
                        TIMEOUT.as_secs(),
                    ),
                }),
            }
        };
        // Previously `let _ = conn.quit().await;` discarded a
        // failed QUIT (mostly observable when the relay closed early). Log at
        // warn naming the host so the drop is not invisible; the probe's
        // verdict (`auth`) is still what the caller gets. QUIT itself is also
        // time-bounded so a hostile relay cannot hold the connection open past
        // the probe's advertised budget.
        match tokio::time::timeout(TIMEOUT, conn.quit()).await {
            Ok(Err(e)) => {
                tracing::warn!(
                    host = %config.smtp_host,
                    error = ?e,
                    "email test_connection: QUIT failed after probe"
                );
            }
            Err(_) => {
                tracing::warn!(
                    host = %config.smtp_host,
                    "email test_connection: QUIT timed out after probe"
                );
            }
            Ok(Ok(_)) => {}
        }
        auth
    }

    /// Run SMTP AUTH on an already-connected session and classify a
    /// rejection as [`SmtpTestStage::Auth`]. Split out from `test_connection` so
    /// the success and authentication-failure paths are unit-testable against an
    /// in-process mock relay without standing up TLS.
    // SPEC-8.19.10
    async fn authenticate(
        conn: &mut AsyncSmtpConnection,
        username: &str,
        password: &str,
    ) -> Result<(), SmtpTestError> {
        let creds = Credentials::new(username.to_string(), password.to_string());
        conn.auth(&[Mechanism::Plain, Mechanism::Login], &creds)
            .await
            .map(|_| ())
            .map_err(|e| SmtpTestError {
                stage: SmtpTestStage::Auth,
                message: format!("Authentication failed: {e}"),
            })
    }

    /// Attach the process-wide branding cache. Called once from
    /// `main` before the listener binds; safe to call again (it replaces).
    pub fn set_branding_cache(&self, cache: std::sync::Arc<crate::models::BrandingCache>) {
        *self.branding.write().unwrap_or_else(|e| e.into_inner()) = Some(cache);
    }

    /// Attach the shared mailer suppression list. Called once
    /// from `main` before the listener binds, alongside the same list handed
    /// to `MailerRelay`, so the read on every EmailService send path and the
    /// read on the relay path consult the one table.
    // SPEC-8.18.11
    pub fn set_suppression_list(&self, list: std::sync::Arc<dyn SuppressionList>) {
        *self.suppression.write().unwrap_or_else(|e| e.into_inner()) = Some(list);
    }

    /// Whether `address` is on the suppression list. `false` when no list is
    /// attached (dev/test construction), never a silent guess when the
    /// attached list errors: the caller surfaces that failure rather than
    /// sending to an address that could not be checked.
    // SPEC-8.18.4: an unreadable list is an error, never a send
    pub async fn is_address_suppressed(&self, address: &str) -> Result<bool, AppError> {
        self.is_suppressed(address).await
    }

    async fn is_suppressed(&self, address: &str) -> Result<bool, AppError> {
        let list = self
            .suppression
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match list {
            Some(list) => list
                .is_suppressed(address)
                .await
                .map_err(|e| AppError::internal(format!("Suppression store unavailable: {e}"))),
            None => Ok(false),
        }
    }

    /// Snapshot the current config (cheap clone under a short read lock; never held across .await).
    ///
    /// `app_name` is overridden from the branding record when one
    /// is attached, so every subject and the template context follow the admin
    /// panel rather than the `APP_NAME` fixed at construction.
    // SPEC-8.18.11
    fn config(&self) -> EmailConfig {
        let mut config = self
            .runtime
            .read()
            .expect("EmailService lock poisoned")
            .config
            .clone();
        if let Some(cache) = self
            .branding
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            config.app_name = cache.brand_name();
        }
        config
    }

    /// Snapshot the current transport (lettre transports are Clone = cheap Arc bump).
    fn transport(&self) -> Option<MailTransport> {
        self.runtime
            .read()
            .expect("EmailService lock poisoned")
            .transport
            .clone()
    }

    /// Snapshot the current fallback transport + its summary, or
    /// `None` if no `SMTP_FALLBACK_*` was set at boot.
    fn fallback(&self) -> Option<(MailTransport, FallbackSummary)> {
        let rt = self.runtime.read().expect("EmailService lock poisoned");
        match (&rt.fallback, &rt.fallback_summary) {
            (Some(t), Some(s)) => Some((t.clone(), s.clone())),
            _ => None,
        }
    }

    /// Per-send wall clock. lettre's own timeout covers only the TCP connect,
    /// so a relay that answers the greeting and then stalls holds the request
    /// (and with it registration, sign-in and Stripe events) indefinitely. 20s
    /// is the SPEC-8.19.8 budget for one relay; past it, treat the send as a
    /// primary failure so the fallback relay still gets a turn.
    const PER_SEND_TIMEOUT: Duration = Duration::from_secs(20);

    async fn send_with_timeout(
        transport: &MailTransport,
        config: &EmailConfig,
        email: Message,
    ) -> Result<(), AppError> {
        match tokio::time::timeout(Self::PER_SEND_TIMEOUT, transport.send(config, email)).await {
            Ok(result) => result,
            Err(_) => Err(AppError::internal(format!(
                "Email send error (relay={}:{}, tls={:?}, user={}, ehlo={}): the relay \
                 stalled past the {}-second send budget",
                config.smtp_host,
                config.smtp_port,
                config.smtp_tls,
                config.smtp_username,
                config.ehlo_name(),
                Self::PER_SEND_TIMEOUT.as_secs(),
            ))),
        }
    }

    /// Deliver `email` through the primary transport, trying the
    /// fallback once if the primary fails for any reason. Returns `Ok(())` when
    /// either transport accepted the message. Logs both attempts so an
    /// operator sees the primary failure in the record even when the fallback
    /// rescued it. Each hand-off is capped at `PER_SEND_TIMEOUT` so a stalled
    /// relay never pins the request.
    async fn deliver(&self, config: &EmailConfig, email: Message) -> Result<(), AppError> {
        let Some(primary) = self.transport() else {
            return Err(AppError::internal(
                "Email send error: no SMTP transport is configured",
            ));
        };
        let fallback = self.fallback();
        match fallback {
            None => Self::send_with_timeout(&primary, config, email).await,
            Some((fb_transport, fb_summary)) => {
                let fb_cfg = fb_summary.as_email_config_overlay(config);
                match Self::send_with_timeout(&primary, config, email.clone()).await {
                    Ok(()) => Ok(()),
                    Err(primary_err) => {
                        tracing::warn!(
                            primary_relay = %config.smtp_host,
                            fallback_relay = %fb_summary.host,
                            error = %primary_err,
                            "primary SMTP send failed; trying SMTP_FALLBACK_*"
                        );
                        match Self::send_with_timeout(&fb_transport, &fb_cfg, email).await {
                            Ok(()) => {
                                tracing::info!(
                                    primary_relay = %config.smtp_host,
                                    fallback_relay = %fb_summary.host,
                                    "SMTP fallback delivered the message after a primary failure"
                                );
                                Ok(())
                            }
                            Err(fallback_err) => {
                                tracing::error!(
                                    primary_relay = %config.smtp_host,
                                    fallback_relay = %fb_summary.host,
                                    primary_error = %primary_err,
                                    fallback_error = %fallback_err,
                                    "both primary and SMTP_FALLBACK_* relays failed"
                                );
                                Err(fallback_err)
                            }
                        }
                    }
                }
            }
        }
    }

    /// Hot-reload the SMTP transport + config (e.g. after an admin update). Rebuilds
    /// the transport because host/port/tls/credentials are baked into it at build time.
    // SPEC-8.18.2
    pub fn reload(&self, config: EmailConfig) -> Result<(), AppError> {
        let transport = Self::build_transport(&config)?;
        let mut rt = self.runtime.write().expect("EmailService lock poisoned");
        rt.transport = transport;
        rt.config = config;
        Ok(())
    }

    /// Create a new email service.
    ///
    /// Delegates to [`Self::new_with_fallback`] with no fallback
    /// transport. New call sites that want the resilience knob should pass
    /// `SmtpFallbackConfig::from_env()?` through `new_with_fallback` instead.
    // SPEC-8.18.12
    pub fn new(config: EmailConfig) -> Result<Self, AppError> {
        Self::new_with_fallback(config, None)
    }

    /// Create the email service with an optional operator-set
    /// secondary SMTP transport. The primary transport is reload-swappable via
    /// [`Self::reload`]; the fallback is set once at boot from
    /// `SMTP_FALLBACK_*` and stays constant across admin saves of the email
    /// settings.
    pub fn new_with_fallback(
        config: EmailConfig,
        fallback: Option<SmtpFallbackConfig>,
    ) -> Result<Self, AppError> {
        let transport = Self::build_transport(&config)?;
        let (fallback_transport, fallback_summary) = match fallback {
            Some(cfg) => {
                let built = Self::build_fallback_transport(&cfg)?;
                let summary = FallbackSummary::from_config(&cfg);
                (Some(built), Some(summary))
            }
            None => (None, None),
        };
        Self::assemble(transport, fallback_transport, fallback_summary, config)
    }

    /// Internal helper so `new`, `new_with_fallback` and `new_capturing` can
    /// share template registration without duplicating the (long) `add_raw_template`
    /// list. Takes an already-built transport pair and the config.
    fn assemble(
        transport: Option<MailTransport>,
        fallback: Option<MailTransport>,
        fallback_summary: Option<FallbackSummary>,
        config: EmailConfig,
    ) -> Result<Self, AppError> {
        let templates = Self::build_templates()?;
        Ok(Self {
            runtime: std::sync::RwLock::new(EmailRuntime {
                transport,
                fallback,
                config,
                fallback_summary,
            }),
            templates,
            branding: std::sync::RwLock::new(None),
            suppression: std::sync::RwLock::new(None),
        })
    }

    /// Register every inline email template on a fresh `Tera`. Extracted so
    /// both `new_with_fallback` (via `assemble`) and the dev/test constructors
    /// share one registration list.
    fn build_templates() -> Result<Tera, AppError> {
        let mut templates = Tera::default();

        // Register base template
        templates
            .add_raw_template(
                "base.html",
                include_str!("../../templates/emails/base.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template("base.txt", include_str!("../../templates/emails/base.txt"))
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        // Register email templates
        templates
            .add_raw_template(
                "magic_link.html",
                include_str!("../../templates/emails/magic_link.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "magic_link.txt",
                include_str!("../../templates/emails/magic_link.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "password_reset.html",
                include_str!("../../templates/emails/password_reset.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "password_reset.txt",
                include_str!("../../templates/emails/password_reset.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "welcome.html",
                include_str!("../../templates/emails/welcome.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "welcome.txt",
                include_str!("../../templates/emails/welcome.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "account_created.html",
                include_str!("../../templates/emails/account_created.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "account_created.txt",
                include_str!("../../templates/emails/account_created.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "payment_failed.html",
                include_str!("../../templates/emails/payment_failed.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "payment_failed.txt",
                include_str!("../../templates/emails/payment_failed.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "grace_period_reminder.html",
                include_str!("../../templates/emails/grace_period_reminder.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "grace_period_reminder.txt",
                include_str!("../../templates/emails/grace_period_reminder.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "membership_canceled.html",
                include_str!("../../templates/emails/membership_canceled.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "membership_canceled.txt",
                include_str!("../../templates/emails/membership_canceled.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "payment_succeeded.html",
                include_str!("../../templates/emails/payment_succeeded.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "payment_succeeded.txt",
                include_str!("../../templates/emails/payment_succeeded.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "password_changed.html",
                include_str!("../../templates/emails/password_changed.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "password_changed.txt",
                include_str!("../../templates/emails/password_changed.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "new_login_location.html",
                include_str!("../../templates/emails/new_login_location.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "new_login_location.txt",
                include_str!("../../templates/emails/new_login_location.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "login_approval.html",
                include_str!("../../templates/emails/login_approval.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "login_approval.txt",
                include_str!("../../templates/emails/login_approval.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "email_change_verify.html",
                include_str!("../../templates/emails/email_change_verify.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "email_change_verify.txt",
                include_str!("../../templates/emails/email_change_verify.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "email_change_notification.html",
                include_str!("../../templates/emails/email_change_notification.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "email_change_notification.txt",
                include_str!("../../templates/emails/email_change_notification.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "email_verify.html",
                include_str!("../../templates/emails/email_verify.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "email_verify.txt",
                include_str!("../../templates/emails/email_verify.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "admin_feedback_notification.html",
                include_str!("../../templates/emails/admin_feedback_notification.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "admin_feedback_notification.txt",
                include_str!("../../templates/emails/admin_feedback_notification.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "feedback_response.html",
                include_str!("../../templates/emails/feedback_response.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "feedback_response.txt",
                include_str!("../../templates/emails/feedback_response.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "support_reply.html",
                include_str!("../../templates/emails/support_reply.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "support_reply.txt",
                include_str!("../../templates/emails/support_reply.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        templates
            .add_raw_template(
                "admin_invite.html",
                include_str!("../../templates/emails/admin_invite.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "admin_invite.txt",
                include_str!("../../templates/emails/admin_invite.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        // The admin "Test email" probe. Deliberately its own
        // template: reusing `welcome` would state a price and account status
        // that are fabricated for the test.
        templates
            .add_raw_template(
                "smtp_test.html",
                include_str!("../../templates/emails/smtp_test.html"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;
        templates
            .add_raw_template(
                "smtp_test.txt",
                include_str!("../../templates/emails/smtp_test.txt"),
            )
            .map_err(|e| AppError::internal(format!("Template error: {}", e)))?;

        Ok(templates)
    }

    /// Create a new email service with default configuration (dev mode)
    pub fn new_dev() -> Self {
        let config = EmailConfig {
            smtp_host: "localhost".to_string(),
            smtp_port: 587,
            smtp_tls: SmtpTls::Starttls,
            smtp_username: String::new(),
            smtp_password: String::new(),
            smtp_ehlo_name: None,
            from_email: "noreply@localhost".to_string(),
            from_name: "localhost".to_string(),
            base_url: "http://localhost:5173".to_string(),
            enabled: false,
            log_tokens: false,
            app_name: "localhost".to_string(),
            admin_notification_emails: Vec::new(),
            support_inbox_email: None,
            imap_host: String::new(),
            imap_port: 993,
            imap_username: String::new(),
            imap_mailbox: "INBOX".to_string(),
            imap_enabled: false,
            imap_poll_secs: 60,
        };

        // Create with minimal template setup for dev
        let templates = Tera::default();

        Self {
            runtime: std::sync::RwLock::new(EmailRuntime {
                transport: None,
                fallback: None,
                config,
                fallback_summary: None,
            }),
            templates,
            branding: std::sync::RwLock::new(None),
            suppression: std::sync::RwLock::new(None),
        }
    }

    /// Test seam: a service whose transport RECORDS every message
    /// instead of connecting to a relay, returned alongside the stub so a test
    /// can read exactly what was handed off (envelope + formatted bytes).
    ///
    /// Not `#[cfg(test)]` because `bunyip-api`'s integration test drives the
    /// relay through the real HTTP stack from outside this crate. Nothing in
    /// either binary may call it; `no_binary_wires_the_capturing_transport` in
    /// `bunyip-api/src/handlers/mailer.rs` fails the build if one does, because
    /// a stub wired into a running deployment would swallow every email while
    /// reporting success.
    // SPEC-8.18.12: test seam: no binary may call it
    pub fn new_capturing(config: EmailConfig) -> (Self, AsyncStubTransport) {
        let stub = AsyncStubTransport::new_ok();
        let service = Self {
            runtime: std::sync::RwLock::new(EmailRuntime {
                transport: Some(MailTransport::Stub(stub.clone())),
                fallback: None,
                config,
                fallback_summary: None,
            }),
            templates: Tera::default(),
            branding: std::sync::RwLock::new(None),
            suppression: std::sync::RwLock::new(None),
        };
        (service, stub)
    }

    /// Test seam: like `new_capturing`, but also installs a
    /// fallback stub. The two stubs are returned so a test can seed one to
    /// error and the other to succeed, then assert that `deliver` routed the
    /// message through the fallback.
    #[cfg(test)]
    pub fn new_capturing_with_fallback(
        config: EmailConfig,
        primary_ok: bool,
        fallback_ok: bool,
    ) -> (Self, AsyncStubTransport, AsyncStubTransport) {
        let primary_stub = if primary_ok {
            AsyncStubTransport::new_ok()
        } else {
            AsyncStubTransport::new_error()
        };
        let fallback_stub = if fallback_ok {
            AsyncStubTransport::new_ok()
        } else {
            AsyncStubTransport::new_error()
        };
        let fallback_summary = Some(FallbackSummary {
            host: "fallback.example.test".to_string(),
            port: 587,
            tls: SmtpTls::Starttls,
            username: "fallback-user".to_string(),
            ehlo: "fallback.example.test".to_string(),
        });
        let service = Self {
            runtime: std::sync::RwLock::new(EmailRuntime {
                transport: Some(MailTransport::Stub(primary_stub.clone())),
                fallback: Some(MailTransport::Stub(fallback_stub.clone())),
                config,
                fallback_summary,
            }),
            templates: Tera::default(),
            branding: std::sync::RwLock::new(None),
            suppression: std::sync::RwLock::new(None),
        };
        (service, primary_stub, fallback_stub)
    }

    /// Build the `From:` mailbox from its two parts so a display name with
    /// commas, colons or quotes (common company names like `Acme, Inc.` or
    /// `A: B`) cannot break RFC 5322 parsing of a joined `Name <addr>` text.
    /// `Mailbox::new` encodes the display name on the wire; address parsing
    /// stays strict so a malformed `from_email` still refuses the send.
    // SPEC-8.18.6
    fn from_mailbox(config: &EmailConfig) -> Result<Mailbox, AppError> {
        let address: Address = config
            .from_email
            .parse()
            .map_err(|e| AppError::internal(format!("Invalid from address: {}", e)))?;
        let display = {
            let trimmed = config.from_name.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        };
        Ok(Mailbox::new(display, address))
    }

    /// The `<uuid@domain>` Message-ID (header form and bare form), with `domain`
    /// taken from `config.from_email` so it aligns with the `From:` / DKIM `d=`
    /// domain.
    // SPEC-8.18.6
    fn new_message_id(config: &EmailConfig) -> (String, String) {
        let domain = config
            .from_email
            .rsplit('@')
            .next()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| {
                tracing::warn!(
                    from_domain = email_domain(&config.from_email),
                    "from_email has no domain; Message-ID uses localhost.invalid"
                );
                "localhost.invalid"
            });
        let bare = format!("{}@{}", uuid::Uuid::new_v4(), domain);
        let header = format!("<{}>", bare);
        (bare, header)
    }

    /// Relay a message composed by another app in the suite and
    /// return its bare Message-ID.
    ///
    /// The `From:` identity is ALWAYS this deployment's configured sending
    /// identity, never anything the caller supplied, so every relayed message
    /// is DKIM/SPF/DMARC-aligned with Bunyip's own verified sending domain and
    /// no calling app can send as another. The caller owns only the recipient,
    /// the subject and the body.
    ///
    /// A disabled or unbuilt transport is an ERROR here, not the silent
    /// dev-mode no-op the template senders take: the calling app hands off
    /// responsibility for the message, so "nothing was sent" must never be
    /// reported to it as success.
    // SPEC-8.18.7, SPEC-8.18.8
    pub async fn send_relay(
        &self,
        to: &str,
        subject: &str,
        text: &str,
        html: Option<&str>,
    ) -> Result<String, AppError> {
        let config = self.config();
        let Some(transport) = self.transport().filter(|_| config.enabled) else {
            tracing::error!(
                to_domain = email_domain(to),
                "mailer relay rejected: SMTP is not configured on this deployment"
            );
            return Err(AppError::upstream(
                "The mailer relay has no SMTP transport configured, so no message was sent.",
            ));
        };

        // A reserved-domain recipient cannot be delivered. Skip
        // the transport and return the bare Message-ID the caller would have
        // got on a real send, so the relay client (an E2E flow, say) treats
        // the result as success rather than an error. Runs after the
        // SMTP-config check so a wholly-unconfigured deployment still
        // surfaces an upstream error (the admin needs to know).
        if is_reserved_recipient(to) {
            let domain = to.rsplit('@').next().unwrap_or("");
            let (message_id_bare, _) = Self::new_message_id(&config);
            tracing::info!(target: "mail", kind = "relay", %domain, %message_id_bare, "mailer relay skipped: reserved recipient");
            return Ok(message_id_bare);
        }

        let (message_id_bare, message_id) = Self::new_message_id(&config);
        let builder = Message::builder()
            .from(Self::from_mailbox(&config)?)
            .to(to.parse().map_err(|e| {
                AppError::validation("to", format!("Invalid recipient address: {}", e))
            })?)
            .subject(subject)
            .message_id(Some(message_id));

        let email = match html {
            Some(html) => builder
                .multipart(
                    lettre::message::MultiPart::alternative()
                        .singlepart(
                            lettre::message::SinglePart::builder()
                                .header(ContentType::TEXT_PLAIN)
                                .body(text.to_string()),
                        )
                        .singlepart(
                            lettre::message::SinglePart::builder()
                                .header(ContentType::TEXT_HTML)
                                .body(html.to_string()),
                        ),
                )
                .map_err(|e| AppError::internal(format!("Email build error: {}", e)))?,
            None => builder
                .header(ContentType::TEXT_PLAIN)
                .body(text.to_string())
                .map_err(|e| AppError::internal(format!("Email build error: {}", e)))?,
        };

        tracing::info!(to_domain = email_domain(to), subject = %subject, "Relayed message queued for delivery");
        // Route through `deliver` so a primary failure falls over
        // to `SMTP_FALLBACK_*` when the operator has configured one.
        let _ = transport; // retained here to keep the earlier `transport = self.transport().filter(...)` null-check as a gate.
        self.deliver(&config, email).await?;
        tracing::info!(to_domain = email_domain(to), subject = %subject, message_id = %message_id_bare, "Relayed message sent");
        Ok(message_id_bare)
    }

    /// Build an RFC 5322 message ready for the transport.
    ///
    /// Every message carries exactly one `Message-ID` header,
    /// `<uuid@domain>`, with `domain` derived from `config.from_email` so it
    /// aligns with the `From:` / DKIM `d=` domain. Gmail (and other RFC-strict
    /// receivers) reject messages that arrive without a `Message-ID`
    /// (`550 5.7.1 RfcMessageNonCompliant`). lettre's builder synthesizes a
    /// `Date` but never a `Message-ID`, so we set it explicitly here rather
    /// than at each call site, since every send routes through this method.
    // SPEC-8.18.6
    fn build_message(
        &self,
        config: &EmailConfig,
        to: &str,
        subject: &str,
        html_body: String,
        text_body: String,
        in_reply_to: Option<&str>,
        references: Option<&str>,
    ) -> Result<(Message, String), AppError> {
        // The bare id (no angle brackets) is returned for storage; the header
        // carries the angle-bracket form.
        let (message_id_bare, message_id) = Self::new_message_id(config);

        let mut builder = Message::builder()
            .from(Self::from_mailbox(config)?)
            .to(to
                .parse()
                .map_err(|e| AppError::internal(format!("Invalid to address: {}", e)))?)
            .subject(subject)
            .message_id(Some(message_id));

        // Point replies at the monitored support inbox so a reply to
        // any system mail lands where the inbound poller ingests it, not at the
        // unattended from_email (noreply@).
        if let Some(support) = config.support_inbox_email.as_deref() {
            builder = builder.reply_to(support.parse().map_err(|e| {
                AppError::internal(format!("Invalid support inbox address: {}", e))
            })?);
        }

        // Thread an app-composed reply back onto the
        // original (angle-bracket header form; the caller formats the ids).
        if let Some(irt) = in_reply_to {
            builder = builder.in_reply_to(irt.to_string());
        }
        if let Some(refs) = references {
            builder = builder.references(refs.to_string());
        }

        let email = builder
            .multipart(
                lettre::message::MultiPart::alternative()
                    .singlepart(
                        lettre::message::SinglePart::builder()
                            .header(ContentType::TEXT_PLAIN)
                            .body(text_body),
                    )
                    .singlepart(
                        lettre::message::SinglePart::builder()
                            .header(ContentType::TEXT_HTML)
                            .body(html_body),
                    ),
            )
            .map_err(|e| AppError::internal(format!("Email build error: {}", e)))?;
        Ok((email, message_id_bare))
    }

    /// Send an email
    // SPEC-8.18.4: single choke point for template senders
    async fn send_email(
        &self,
        config: &EmailConfig,
        to: &str,
        subject: &str,
        html_body: String,
        text_body: String,
    ) -> Result<(), AppError> {
        // Every template sender routes through here, so this is
        // the one place a suppressed recipient (a hard bounce or a spam
        // complaint) is guaranteed to be stopped, rather than depending on
        // each of the ~19 callers to check for itself.
        if self.is_suppressed(to).await? {
            tracing::warn!(to_domain = email_domain(to), subject = %subject, "Email skipped: recipient is suppressed");
            return Ok(());
        }
        // An RFC 2606 / RFC 6761 reserved recipient (`.test`,
        // `.invalid`, `.example`, `.localhost`, `example.{com,net,org}`) has
        // no MX record anywhere, so handing it to a relay is always a bounce.
        // Logged by domain only (never the full address, to avoid printing
        // live-looking PII from a seed row).
        if is_reserved_recipient(to) {
            let domain = to.rsplit('@').next().unwrap_or("");
            tracing::info!(target: "mail", kind = "transactional", %domain, "Email skipped: reserved recipient");
            return Ok(());
        }

        let transport = self.transport();
        if let Some(transport) = transport {
            let (email, _message_id) =
                self.build_message(config, to, subject, html_body, text_body, None, None)?;

            // Log the handoff to the transport so an attempt is
            // visible even when the send below fails. Pairs with the
            // "Email sent successfully" line to bracket every delivery.
            tracing::info!(to_domain = email_domain(to), subject = %subject, "Email queued for delivery");

            // Route through `deliver` for the fallback path.
            let _ = transport;
            self.deliver(config, email).await?;

            tracing::info!(to_domain = email_domain(to), subject = %subject, "Email sent successfully");
        } else {
            tracing::info!(
                to_domain = email_domain(to),
                subject = %subject,
                "Email not sent (dev mode)"
            );
        }

        Ok(())
    }

    /// Send an app-composed reply to a support ticket, threaded onto the
    /// original via In-Reply-To / References. Returns the bare Message-ID of the
    /// sent reply, to store on the outbound support message.
    // SPEC-8.18.9
    pub async fn send_support_reply(
        &self,
        to: &str,
        subject: &str,
        message: &str,
        in_reply_to: Option<String>,
        references: Option<String>,
    ) -> Result<String, AppError> {
        let config = self.config();
        // A disabled or unbuilt transport is an ERROR here, not
        // the silent dev-mode no-op the template senders take (mirrors
        // `send_relay`): the admin needs to know the reply did not go out,
        // so the caller must never record a phantom sent message.
        let Some(transport) = self.transport().filter(|_| config.enabled) else {
            return Err(AppError::internal(
                "email is disabled; support replies cannot be sent",
            ));
        };

        // This sender does not route through `send_email`, so it
        // carries its own check. An admin reply is not best-effort like the
        // template sends above: the admin needs to know the reply did not go
        // out, so a suppressed recipient is an error here rather than a
        // silent skip.
        if self.is_suppressed(to).await? {
            tracing::warn!(to_domain = email_domain(to), subject = %subject, "Support reply skipped: recipient is suppressed");
            return Err(AppError::validation(
                "to",
                "This recipient is on the mailer suppression list and cannot be sent to.",
            ));
        }
        // Refuse rather than silently skip. A support reply is
        // typed by an admin; a reserved-domain recipient here is a misuse
        // (the ticket's original sender address needs correcting), not a
        // seed row to silently drop.
        if is_reserved_recipient(to) {
            let domain = to.rsplit('@').next().unwrap_or("");
            tracing::info!(target: "mail", kind = "support_reply", %domain, "Support reply refused: reserved recipient");
            return Err(AppError::validation(
                "to",
                "This recipient's domain is reserved for test or documentation use and cannot receive mail.",
            ));
        }

        let mut context = self.base_context(&config);
        context.insert("response_message", &message);
        let (html, text) = self.render_template("support_reply", &context)?;
        let (email, message_id) = self.build_message(
            &config,
            to,
            subject,
            html,
            text,
            in_reply_to.as_deref(),
            references.as_deref(),
        )?;
        tracing::info!(to_domain = email_domain(to), subject = %subject, "Support reply queued for delivery");
        // Route through `deliver` for the fallback path.
        let _ = transport;
        self.deliver(&config, email).await?;
        tracing::info!(to_domain = email_domain(to), subject = %subject, "Support reply sent");
        Ok(message_id)
    }

    /// Render a template
    fn render_template(&self, name: &str, context: &Context) -> Result<(String, String), AppError> {
        let html = self
            .templates
            .render(&format!("{}.html", name), context)
            .map_err(|e| AppError::internal(format!("Template render error: {}", e)))?;
        let text = self
            .templates
            .render(&format!("{}.txt", name), context)
            .map_err(|e| AppError::internal(format!("Template render error: {}", e)))?;
        Ok((html, text))
    }

    /// Get base context with common variables
    fn base_context(&self, config: &EmailConfig) -> Context {
        let mut context = Context::new();
        context.insert("base_url", &config.base_url);
        context.insert("app_name", &config.app_name);
        context.insert("year", &Utc::now().year());
        context
    }

    /// Send magic link email
    // SPEC-8.19.1, SPEC-8.19.2, SPEC-8.19.3, SPEC-8.19.4
    pub async fn send_magic_link(&self, email: &str, token: &str) -> Result<(), AppError> {
        let config = self.config();
        let magic_link_url = format!("{}/magic-link?token={}", config.base_url, token);

        if !config.enabled {
            // Never log the token (or any URL containing it) at INFO: the
            // single-use token is a bearer credential and this path also runs
            // in production deployments without SMTP.
            tracing::info!(
                email_domain = email_domain(email),
                "Magic link (dev mode) - token suppressed"
            );
            if config.log_tokens {
                tracing::debug!(email = %email, link = %magic_link_url, "Magic link URL (EMAIL_LOG_TOKENS)");
            }
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("magic_link_url", &magic_link_url);

        let (html, text) = self.render_template("magic_link", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Sign in to {}", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send password reset email. `country` is the full name of the country the
    /// request came from, or `None` when it could not be resolved
    /// (admin-initiated reset, a local IP, or no GeoIP DB); the template shows
    /// the "(from ...)" clause only when it is present.
    // SPEC-8.19.1, SPEC-8.19.2, SPEC-8.19.3, SPEC-8.19.4, SPEC-8.19.5
    pub async fn send_password_reset(
        &self,
        email: &str,
        token: &str,
        country: Option<&str>,
    ) -> Result<(), AppError> {
        let config = self.config();
        let reset_url = password_reset_confirm_url(&config.base_url, token);

        if !config.enabled {
            tracing::info!(
                email_domain = email_domain(email),
                "Password reset link (dev mode) - token suppressed"
            );
            if config.log_tokens {
                tracing::debug!(email = %email, link = %reset_url, "Password reset URL (EMAIL_LOG_TOKENS)");
            }
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("reset_url", &reset_url);
        // Empty string when absent so the Tera `{% if country %}` guard is false.
        context.insert("country", &country.unwrap_or(""));

        let (html, text) = self.render_template("password_reset", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Reset your {} password", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send account creation email. `email_verified` gates the "verify your
    /// email" clause: password signup leaves the address unverified (the
    /// onboarding page fires the verify step), while magic-link signup verifies
    /// it as part of the flow, so that path passes `true` to suppress the prompt.
    // SPEC-8.19.1, SPEC-8.19.4
    pub async fn send_account_created(
        &self,
        email: &str,
        email_verified: bool,
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(
                email_domain = email_domain(email),
                "Account created email (dev mode - not sending)"
            );
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("dashboard_url", &format!("{}/dashboard", config.base_url));
        context.insert("email_verified", &email_verified);

        let (html, text) = self.render_template("account_created", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Welcome to {}!", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send password changed notification email
    // SPEC-8.19.1, SPEC-8.19.4
    pub async fn send_password_changed(&self, email: &str) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(
                email_domain = email_domain(email),
                "Password changed email (dev mode - not sending)"
            );
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("dashboard_url", &format!("{}/dashboard", config.base_url));

        let (html, text) = self.render_template("password_changed", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Your {} password was changed", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Alert the user that a sign-in came from a country they have
    /// not signed in from before. Best-effort at the call site (login must never
    /// fail if this does not send).
    // SPEC-8.19.1, SPEC-8.19.4
    pub async fn send_new_login_location(
        &self,
        email: &str,
        country: &str,
        ip: &str,
        when: &str,
        user_agent: &str,
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(email_domain = email_domain(email), country = %country, "New-login-location email (dev mode - not sending)");
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("country", &country);
        context.insert("ip", &ip);
        context.insert("when", &when);
        context.insert("user_agent", &user_agent);
        context.insert("dashboard_url", &format!("{}/dashboard", config.base_url));

        let (html, text) = self.render_template("new_login_location", &context)?;
        self.send_email(
            &config,
            email,
            &format!("New sign-in to your {} account", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Email a one-time code to approve a suspicious sign-in. The
    /// code is a bearer credential, so like the magic link it is never logged at
    /// INFO and is emitted at DEBUG only under EMAIL_LOG_TOKENS. Best-effort at
    /// the call site (login must never fail if this does not send).
    // SPEC-8.19.1, SPEC-8.19.2, SPEC-8.19.4, SPEC-8.19.5: ttl_minutes mirrors the code expiry
    pub async fn send_login_approval_code(
        &self,
        email: &str,
        code: &str,
        location: &str,
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(
                email_domain = email_domain(email),
                "Login approval code (dev mode) - code suppressed"
            );
            if config.log_tokens {
                tracing::debug!(email = %email, code = %code, "Login approval code (EMAIL_LOG_TOKENS)");
            }
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("code", &code);
        context.insert("location", &location);
        // Cosmetic: keep in sync with LOGIN_APPROVAL_TTL_MINUTES in auth.rs.
        context.insert("ttl_minutes", &15);
        context.insert("dashboard_url", &format!("{}/dashboard", config.base_url));

        let (html, text) = self.render_template("login_approval", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Approve your sign-in to {}", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send welcome email after membership activation.
    ///
    /// `interval` is the Stripe recurring interval (`"month"` / `"year"`) of the
    /// locked price when it is known; `None` drops the price sentence entirely
    /// so a yearly plan is never advertised as monthly. The caller resolves
    /// the interval from the Stripe price; callers that cannot (the zero
    /// dunite API does not expose `recurring.interval` yet) pass `None`,
    /// which is the "unknown price" fallback SPEC-8.19.6 asks for.
    // SPEC-8.19.1, SPEC-8.19.4, SPEC-8.19.6
    pub async fn send_welcome(
        &self,
        email: &str,
        price_cents: i32,
        interval: Option<&str>,
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(
                email_domain = email_domain(email),
                price = price_cents,
                interval = interval.unwrap_or("(unknown)"),
                "Welcome email (dev mode)"
            );
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("dashboard_url", &format!("{}/dashboard", config.base_url));
        // Only pass `price` and `interval` when BOTH are known. The template
        // renders the price sentence inside a `{% if price and interval %}`
        // guard so an unknown interval leaves the sentence out rather than
        // asserting "/month" at a yearly subscriber.
        if let Some(interval) = interval.filter(|s| !s.trim().is_empty()) {
            context.insert("price", &format!("{:.2}", price_cents as f64 / 100.0));
            context.insert("interval", interval);
        }

        let (html, text) = self.render_template("welcome", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Welcome to {}!", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send payment failed email
    // SPEC-8.19.1, SPEC-8.19.4
    pub async fn send_payment_failed(
        &self,
        email: &str,
        days_remaining: i32,
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(
                email_domain = email_domain(email),
                days = days_remaining,
                "Payment failed email (dev mode)"
            );
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert(
            "billing_url",
            &format!("{}{}", config.base_url, MEMBERSHIP_PATH),
        );
        context.insert("days_remaining", &days_remaining);

        let (html, text) = self.render_template("payment_failed", &context)?;
        self.send_email(
            &config,
            email,
            "Action required: Payment failed",
            html,
            text,
        )
        .await
    }

    /// Send grace period reminder email
    // SPEC-8.19.1, SPEC-8.19.4
    pub async fn send_grace_period_reminder(
        &self,
        email: &str,
        days_remaining: i32,
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(
                email_domain = email_domain(email),
                days = days_remaining,
                "Grace period reminder email (dev mode)"
            );
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert(
            "billing_url",
            &format!("{}{}", config.base_url, MEMBERSHIP_PATH),
        );
        context.insert("days_remaining", &days_remaining);

        let (html, text) = self.render_template("grace_period_reminder", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Only {} days left to update payment", days_remaining),
            html,
            text,
        )
        .await
    }

    /// Send membership canceled email
    // SPEC-8.19.1, SPEC-8.19.4, SPEC-8.19.6
    pub async fn send_membership_canceled(
        &self,
        email: &str,
        end_date: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(email_domain = email_domain(email), end_date = %end_date, "Membership canceled email (dev mode)");
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("end_date", &end_date.format("%B %d, %Y").to_string());
        context.insert("resubscribe_url", &format!("{}/pricing", config.base_url));

        let (html, text) = self.render_template("membership_canceled", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Your {} membership has been canceled", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send email change verification email (to new address)
    // SPEC-8.19.1, SPEC-8.19.2, SPEC-8.19.3, SPEC-8.19.4, SPEC-8.19.7
    pub async fn send_email_change_verify(&self, email: &str, token: &str) -> Result<(), AppError> {
        let config = self.config();
        let verify_url = format!("{}/settings/confirm-email?token={}", config.base_url, token);

        if !config.enabled {
            tracing::info!(
                email_domain = email_domain(email),
                "Email change verify link (dev mode) - token suppressed"
            );
            if config.log_tokens {
                tracing::debug!(email = %email, link = %verify_url, "Email change verify URL (EMAIL_LOG_TOKENS)");
            }
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("verify_url", &verify_url);

        let (html, text) = self.render_template("email_change_verify", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Verify your new {} email address", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send email change notification (to old address)
    // SPEC-8.19.1, SPEC-8.19.4, SPEC-8.19.7
    pub async fn send_email_change_notification(
        &self,
        old_email: &str,
        new_email: &str,
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(
                old_email_domain = email_domain(old_email),
                new_email_domain = email_domain(new_email),
                "Email change notification (dev mode - not sending)"
            );
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("new_email", new_email);
        context.insert("dashboard_url", &format!("{}/dashboard", config.base_url));

        let (html, text) = self.render_template("email_change_notification", &context)?;
        self.send_email(
            &config,
            old_email,
            &format!("Your {} email address was changed", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send email verification link
    // SPEC-8.19.1, SPEC-8.19.2, SPEC-8.19.3, SPEC-8.19.4
    pub async fn send_email_verify(&self, email: &str, token: &str) -> Result<(), AppError> {
        let config = self.config();
        let verify_url = format!("{}/settings/verify-email?token={}", config.base_url, token);

        if !config.enabled {
            // Previously logged the single-use token link at
            // INFO. Match the magic-link / reset / change-verify shape: info
            // without the token, debug with the link only under
            // `EMAIL_LOG_TOKENS`.
            tracing::info!(
                email_domain = email_domain(email),
                "Email verify (dev mode - token suppressed)"
            );
            if config.log_tokens {
                tracing::debug!(email = %email, link = %verify_url, "Email verify link (EMAIL_LOG_TOKENS)");
            }
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("verify_url", &verify_url);

        let (html, text) = self.render_template("email_verify", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Verify your {} email address", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send payment succeeded (receipt) email
    // SPEC-8.19.1, SPEC-8.19.4, SPEC-8.19.6
    pub async fn send_payment_succeeded(
        &self,
        email: &str,
        amount_cents: i32,
        currency: Option<&str>,
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled {
            tracing::info!(
                email_domain = email_domain(email),
                amount = amount_cents,
                currency = currency,
                "Payment succeeded email (dev mode)"
            );
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("amount", &format!("{:.2}", amount_cents as f64 / 100.0));
        context.insert(
            "currency_symbol",
            &currency_symbol(currency.unwrap_or("usd")),
        );
        context.insert("dashboard_url", &format!("{}/dashboard", config.base_url));

        let (html, text) = self.render_template("payment_succeeded", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Payment received - {}", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Notify admins about newly submitted feedback
    // SPEC-8.19.1, SPEC-8.19.4, SPEC-8.19.7: first send error stops the loop
    pub async fn send_admin_feedback_notification(
        &self,
        admin_url: &str,
        recipients: &[String],
    ) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled || recipients.is_empty() {
            tracing::info!(
                recipients = recipients.len(),
                "Feedback notification email skipped"
            );
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("admin_url", admin_url);

        let (html, text) = self.render_template("admin_feedback_notification", &context)?;
        for recipient in recipients {
            self.send_email(
                &config,
                recipient,
                &format!("New feedback received - {}", config.app_name),
                html.clone(),
                text.clone(),
            )
            .await?;
        }

        Ok(())
    }

    /// Send a feedback response to the original submitter
    // SPEC-8.19.1, SPEC-8.19.4
    pub async fn send_feedback_response(
        &self,
        email: &str,
        feedback: &Feedback,
    ) -> Result<(), AppError> {
        // Refuse to send when there is no admin response. A blank
        // reply body is never the intended content of a feedback response
        // email, and the previous `unwrap_or("")` would mail the user an
        // empty-body form letter if an admin somehow invoked this with the
        // response column unset.
        let response = feedback
            .admin_response
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::validation(
                    "admin_response",
                    "Cannot send a feedback response with no response text.",
                )
            })?;

        let config = self.config();
        if !config.enabled {
            tracing::info!(feedback_id = %feedback.id, email_domain = email_domain(email), "Feedback response email skipped");
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert(
            "subject_line",
            &feedback.subject.as_deref().unwrap_or("Your feedback"),
        );
        context.insert("original_message", &feedback.message);
        context.insert("response_message", response);

        let (html, text) = self.render_template("feedback_response", &context)?;
        self.send_email(
            &config,
            email,
            &format!("Response to your feedback - {}", config.app_name),
            html,
            text,
        )
        .await
    }

    /// Send admin invite email
    // SPEC-8.19.1, SPEC-8.19.2, SPEC-8.19.3, SPEC-8.19.4
    pub async fn send_admin_invite(&self, email: &str, token: &str) -> Result<(), AppError> {
        let config = self.config();
        let invite_url = format!("{}/invite/accept?token={}", config.base_url, token);

        if !config.enabled {
            // Previously logged the single-use invite token at
            // INFO. Same shape as magic-link / reset: info without the token,
            // debug with the link only under `EMAIL_LOG_TOKENS`.
            tracing::info!(
                email_domain = email_domain(email),
                "Admin invite (dev mode - token suppressed)"
            );
            if config.log_tokens {
                tracing::debug!(email = %email, link = %invite_url, "Admin invite link (EMAIL_LOG_TOKENS)");
            }
            return Ok(());
        }

        let mut context = self.base_context(&config);
        context.insert("invite_url", &invite_url);

        let (html, text) = self.render_template("admin_invite", &context)?;
        self.send_email(
            &config,
            email,
            &format!(
                "You've been invited to join {} as an admin",
                config.app_name
            ),
            html,
            text,
        )
        .await
    }

    /// Send the admin "Test email" probe to `to` (always the
    /// signed-in admin's own address) through the live transport.
    ///
    /// Unlike every other sender, a disabled email service is an error here
    /// rather than a silent no-op: the operator clicked this to learn whether
    /// mail actually leaves, so "nothing was sent" must never read as success.
    // SPEC-8.18.10, SPEC-8.19.4: a disabled service is an error, not a silent no-op
    pub async fn send_test_message(&self, to: &str) -> Result<(), AppError> {
        let config = self.config();
        if !config.enabled || self.transport().is_none() {
            return Err(AppError::internal(
                "Email sending is disabled, so no test message was sent.",
            ));
        }

        // `send_email` returns `Ok(())` for a suppressed or
        // RFC-reserved recipient so transactional senders degrade gracefully,
        // but this probe exists precisely so the operator can learn whether
        // mail actually leaves. Refuse those recipients up front rather than
        // reading as success when nothing was sent.
        if self.is_suppressed(to).await? {
            return Err(AppError::validation(
                "to",
                "This address is on the suppression list, so no test message was sent.",
            ));
        }
        if is_reserved_recipient(to) {
            return Err(AppError::validation(
                "to",
                "This address is an RFC-reserved domain with no deliverable MX, so no test message was sent.",
            ));
        }

        let mut context = self.base_context(&config);
        context.insert("smtp_host", &config.smtp_host);
        context.insert(
            "sent_at",
            &Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        );

        let (html, text) = self.render_template("smtp_test", &context)?;
        self.send_email(
            &config,
            to,
            &format!("{} SMTP test message", config.app_name),
            html,
            text,
        )
        .await
    }
}

impl Default for EmailService {
    fn default() -> Self {
        Self::new_dev()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use dunite_mailer::SuppressionReason;

    #[test]
    fn currency_symbol_maps_the_common_codes_and_falls_back_safely() {
        assert_eq!(currency_symbol("usd"), "$");
        assert_eq!(currency_symbol("USD"), "$");
        assert_eq!(currency_symbol("eur"), "\u{20AC}");
        assert_eq!(currency_symbol("gbp"), "\u{00A3}");
        assert_eq!(currency_symbol("jpy"), "\u{00A5}");
        assert_eq!(currency_symbol("cad"), "$");
        // An uncommon code reads as the uppercase code plus a space so the
        // template does not render CHF12.50.
        assert_eq!(currency_symbol("chf"), "CHF ");
    }

    /// Predicate table: each row is `(address, expected_reserved,
    /// why)`. Covers each reserved TLD (RFC 2606 / RFC 6761), each reserved
    /// SLD (RFC 2606), the AC cases named on the ticket, and the shape
    /// gotchas (trailing dot, mixed case, no `@`, empty domain).
    #[test]
    fn is_reserved_recipient_matches_the_rfc_2606_and_6761_set() {
        for (addr, expected, why) in [
            ("ada.lovelace@demo.example.test", true, "RFC 6761 .test"),
            ("x@example.invalid", true, "RFC 6761 .invalid"),
            ("a@sub.example", true, "RFC 2606 .example"),
            ("root@localhost", true, "RFC 6761 .localhost"),
            ("admin@mail.localhost", true, "RFC 6761 .localhost"),
            ("alice@example.com", true, "RFC 2606 example.com"),
            ("alice@example.net", true, "RFC 2606 example.net"),
            ("alice@example.org", true, "RFC 2606 example.org"),
            ("X@Example.COM.", true, "case + trailing dot"),
            ("noreply@test", true, "bare reserved label"),
            (
                "not-an-address",
                false,
                "malformed, lettre surfaces the parse error",
            ),
            (
                "missing@",
                false,
                "empty domain, lettre surfaces the parse error",
            ),
            (
                "a@example.company.com",
                false,
                "real domain containing 'example'",
            ),
            ("a@test.io", false, "real domain, .io is public"),
            (
                "staff@prod.example.com",
                false,
                "the real deployment domain",
            ),
            ("person@mail.example.com", false, "a real address"),
        ] {
            assert_eq!(is_reserved_recipient(addr), expected, "{addr}: {why}");
        }
    }

    /// Everything on the suppression list, mirroring `mailer_relay`'s own
    /// `SuppressAll` fake so both the relay's guard and `EmailService`'s guard
    /// are proven with the same shape of double.
    struct SuppressAll;

    #[async_trait]
    impl SuppressionList for SuppressAll {
        async fn is_suppressed(
            &self,
            _address: &str,
        ) -> Result<bool, dunite_mailer::SuppressionError> {
            Ok(true)
        }

        async fn suppress(
            &self,
            _address: &str,
            _reason: SuppressionReason,
            _detail: Option<&str>,
        ) -> Result<(), dunite_mailer::SuppressionError> {
            Ok(())
        }
    }

    /// `send_email` is the shared choke point behind every
    /// template sender. A suppressed recipient is skipped before the
    /// transport is ever touched, and the call still reports success (the
    /// caller's template send is best-effort, matching the mailer relay's own
    /// silent-skip contract for a bounced or complained-about address).
    #[tokio::test]
    async fn send_email_skips_a_suppressed_recipient_before_the_transport() {
        let (service, stub) = EmailService::new_capturing(config_with_smtp(
            "smtp.example.test",
            587,
            SmtpTls::Starttls,
        ));
        service.set_suppression_list(std::sync::Arc::new(SuppressAll));

        let result = service
            .send_email(
                &service.config(),
                "bounced@example.com",
                "Your magic link",
                "<p>link</p>".to_string(),
                "link".to_string(),
            )
            .await;

        assert!(result.is_ok(), "a suppressed send is skipped, not failed");
        assert!(
            stub.messages().await.is_empty(),
            "a suppressed recipient must never reach the transport"
        );
    }

    /// `send_support_reply` does not route through `send_email`,
    /// so it carries its own suppression check. Unlike the template sends,
    /// this one surfaces as an error: the admin composing the reply needs to
    /// know it did not go out.
    #[tokio::test]
    async fn send_support_reply_refuses_a_suppressed_recipient() {
        let (service, stub) = EmailService::new_capturing(config_with_smtp(
            "smtp.example.test",
            587,
            SmtpTls::Starttls,
        ));
        service.set_suppression_list(std::sync::Arc::new(SuppressAll));

        let err = service
            .send_support_reply("bounced@example.com", "Re: ticket", "body", None, None)
            .await
            .expect_err("a suppressed recipient must be refused");

        assert!(
            err.to_string().contains("suppression list"),
            "expected a suppression error, got: {err}"
        );
        assert!(
            stub.messages().await.is_empty(),
            "a suppressed recipient must never reach the transport"
        );
    }

    /// A primary-transport failure falls over to `SMTP_FALLBACK_*`.
    /// The fallback stub reports success, so `send_email` returns Ok, and the
    /// primary stub's own `messages()` log shows the message was still handed
    /// to it (lettre's stub appends on send_raw regardless of the response).
    ///
    /// The recipient's domain is deliberately NOT one of the RFC 2606 / 6761
    /// reserved TLDs: `send_email` skips those before the transport, so a test
    /// built around `user@example.com` never exercises the transport path.
    #[tokio::test]
    async fn primary_failure_falls_over_to_the_smtp_fallback_transport() {
        let (service, primary, fallback) = EmailService::new_capturing_with_fallback(
            config_with_smtp("smtp.example.test", 587, SmtpTls::Starttls),
            /* primary_ok = */ false,
            /* fallback_ok = */ true,
        );
        let result = service
            .send_email(
                &service.config(),
                "user@dev.example.net",
                "Your magic link",
                "<p>link</p>".to_string(),
                "link".to_string(),
            )
            .await;
        assert!(
            result.is_ok(),
            "primary failed but fallback succeeded; send must return Ok: {result:?}"
        );
        assert_eq!(
            fallback.messages().await.len(),
            1,
            "the fallback received the message"
        );
        // The stub's log records every send_raw regardless of the response,
        // so the primary also sees the attempt. The point of the test is that
        // the caller sees Ok even though the primary errored.
        assert_eq!(primary.messages().await.len(), 1, "primary was tried first");
    }

    /// When BOTH the primary and the fallback fail, the error is
    /// the fallback's (last one tried); the primary's error is in the log.
    #[tokio::test]
    async fn both_relays_failing_surfaces_the_fallback_error() {
        let (service, _primary, _fallback) = EmailService::new_capturing_with_fallback(
            config_with_smtp("smtp.example.test", 587, SmtpTls::Starttls),
            /* primary_ok = */ false,
            /* fallback_ok = */ false,
        );
        let err = service
            .send_email(
                &service.config(),
                "user@dev.example.net",
                "Your magic link",
                "<p>link</p>".to_string(),
                "link".to_string(),
            )
            .await
            .expect_err("both transports failed, send must return Err");
        // The error names the fallback relay (error context on the final
        // attempt), not the primary.
        assert!(
            err.to_string().contains("fallback.example.test"),
            "the surfaced error names the fallback relay: {err}"
        );
    }

    /// Without a fallback configured, today's single-transport
    /// behaviour is unchanged. A primary success returns Ok as before.
    #[tokio::test]
    async fn no_fallback_keeps_single_transport_semantics() {
        let (service, stub) = EmailService::new_capturing(config_with_smtp(
            "smtp.example.test",
            587,
            SmtpTls::Starttls,
        ));
        let result = service
            .send_email(
                &service.config(),
                "user@dev.example.net",
                "Hello",
                "<p>Hi</p>".to_string(),
                "Hi".to_string(),
            )
            .await;
        assert!(result.is_ok());
        assert_eq!(stub.messages().await.len(), 1);
    }

    /// With `config.enabled = false`, `send_support_reply` must
    /// error before any template renders or Message-ID is generated, rather
    /// than the sibling template senders' silent dev-mode no-op, because the
    /// caller treats `Ok` as proof the reply was actually sent.
    #[tokio::test]
    async fn send_support_reply_errors_when_email_is_disabled() {
        let mut config = config_with_smtp("smtp.example.test", 587, SmtpTls::Starttls);
        config.enabled = false;
        let (service, stub) = EmailService::new_capturing(config);

        let err = service
            .send_support_reply("user@example.com", "Re: ticket", "body", None, None)
            .await
            .expect_err("a disabled transport must be refused, not silently accepted");

        assert!(
            err.to_string().contains("disabled"),
            "expected a disabled-email error, got: {err}"
        );
        assert!(
            stub.messages().await.is_empty(),
            "no message may reach the transport when email is disabled"
        );
    }

    /// A seed row or an E2E address at a reserved domain never
    /// reaches the transport. The template-send surface returns the usual
    /// `Ok(())` so the caller behaves as if the mail went out; the relay
    /// surface returns the bare Message-ID it would have minted. Both
    /// variants proven here with a stub transport that records any
    /// handoff.
    #[tokio::test]
    async fn send_email_skips_a_reserved_recipient_before_the_transport() {
        let (service, stub) = EmailService::new_capturing(config_with_smtp(
            "smtp.example.test",
            587,
            SmtpTls::Starttls,
        ));

        let result = service
            .send_email(
                &service.config(),
                "ada.lovelace@demo.example.test",
                "Welcome",
                "<p>body</p>".to_string(),
                "body".to_string(),
            )
            .await;

        assert!(
            result.is_ok(),
            "a reserved recipient is skipped, not failed"
        );
        assert!(
            stub.messages().await.is_empty(),
            "a reserved recipient must never reach the transport"
        );
    }

    /// The relay surface returns a bare Message-ID even on the
    /// skip, so the calling app (E2E or another suite member) treats the
    /// result as a real delivery would and never records a failure.
    #[tokio::test]
    async fn send_relay_skips_a_reserved_recipient_before_the_transport() {
        let (service, stub) = EmailService::new_capturing(config_with_smtp(
            "smtp.example.test",
            587,
            SmtpTls::Starttls,
        ));

        let message_id = service
            .send_relay("rel@example.invalid", "Subject", "text", None)
            .await
            .expect("reserved relay returns success");

        assert!(
            !message_id.is_empty(),
            "a reserved relay returns a bare message-id so the caller behaves as on a real send"
        );
        assert!(
            stub.messages().await.is_empty(),
            "a reserved recipient must never reach the transport"
        );
    }

    /// A support reply typed by an admin to a reserved domain is
    /// refused (not silently skipped). The admin needs to know the reply
    /// did not go out so they can correct the ticket's sender address.
    #[tokio::test]
    async fn send_support_reply_refuses_a_reserved_recipient() {
        let (service, stub) = EmailService::new_capturing(config_with_smtp(
            "smtp.example.test",
            587,
            SmtpTls::Starttls,
        ));

        let err = service
            .send_support_reply("x@example.invalid", "Re: ticket", "body", None, None)
            .await
            .expect_err("a reserved recipient must be refused for an admin reply");

        assert!(
            err.to_string().contains("reserved"),
            "expected a reserved-recipient error, got: {err}"
        );
        assert!(
            stub.messages().await.is_empty(),
            "a reserved recipient must never reach the transport"
        );
    }

    /// Build a fully-templated service (every template parses through
    /// `EmailService::new`) for palette/rendering assertions.
    fn service_all_templates() -> EmailService {
        EmailService::new(EmailConfig {
            smtp_host: "localhost".to_string(),
            smtp_port: 587,
            smtp_tls: SmtpTls::Starttls,
            smtp_username: String::new(),
            smtp_password: String::new(),
            smtp_ehlo_name: None,
            from_email: "noreply@dev.example.net".to_string(),
            from_name: "PSA Staging".to_string(),
            base_url: "http://localhost:5173".to_string(),
            enabled: false,
            log_tokens: false,
            app_name: "PSA Staging".to_string(),
            admin_notification_emails: Vec::new(),
            support_inbox_email: None,
            imap_host: String::new(),
            imap_port: 993,
            imap_username: String::new(),
            imap_mailbox: "INBOX".to_string(),
            imap_enabled: false,
            imap_poll_secs: 60,
        })
        .expect("email service builds and all templates parse")
    }

    /// Transactional emails render on a layered dark palette, not a
    /// single black fill. The shared shell gives three visually distinct tones
    /// (outer page, raised card, footer panel) and keeps green for accents and
    /// CTAs only, so body copy never renders green-on-near-black. Covers the
    /// welcome, the login-location alert, and the new-device (login approval)
    /// email per the acceptance criteria.
    #[test]
    fn transactional_emails_use_the_layered_palette() {
        let service = service_all_templates();
        let config = service.config();

        // Palette tokens locked. Update these only when the
        // palette is deliberately revised (they are the redesign's contract).
        const PAGE_BG: &str = "#0c0f0c";
        const CARD_BG: &str = "#232b22";
        const FOOTER_BG: &str = "#141a13";
        const ACCENT_GREEN: &str = "#74c47c";
        // Retired: the flat near-black card fill and the
        // a8n-tools blue heading that leaked in from the visual reference.
        const RETIRED_CARD_BG: &str = "#1c211c";
        const RETIRED_BLUE: &str = "#e0e0e8";

        let welcome = {
            let mut ctx = service.base_context(&config);
            ctx.insert("price", &"29.00");
            ctx.insert("dashboard_url", &"http://localhost:5173/dashboard");
            service
                .render_template("welcome", &ctx)
                .expect("welcome renders")
                .0
        };
        let login_location = {
            let mut ctx = service.base_context(&config);
            ctx.insert("country", &"Germany");
            ctx.insert("ip", &"203.0.113.7");
            ctx.insert("when", &"2026-08-18 14:00 UTC");
            ctx.insert("user_agent", &"Firefox on Linux");
            ctx.insert("dashboard_url", &"http://localhost:5173/dashboard");
            service
                .render_template("new_login_location", &ctx)
                .expect("login-location renders")
                .0
        };
        let login_approval = {
            let mut ctx = service.base_context(&config);
            ctx.insert("code", &"482913");
            ctx.insert("location", &"Germany");
            ctx.insert("ttl_minutes", &15);
            ctx.insert("dashboard_url", &"http://localhost:5173/dashboard");
            service
                .render_template("login_approval", &ctx)
                .expect("login-approval renders")
                .0
        };

        for (name, html) in [
            ("welcome", &welcome),
            ("new_login_location", &login_location),
            ("login_approval", &login_approval),
        ] {
            // Three visually distinct layer tones, not a single black fill.
            assert!(html.contains(PAGE_BG), "{name}: outer page tone present");
            assert!(html.contains(CARD_BG), "{name}: raised card tone present");
            assert!(html.contains(FOOTER_BG), "{name}: footer tone present");
            // Green kept for accents/CTAs.
            assert!(html.contains(ACCENT_GREEN), "{name}: accent green present");
            // The retired flat palette and the a8n-tools blue are gone.
            assert!(
                !html.contains(RETIRED_CARD_BG),
                "{name}: flat near-black card retired"
            );
            assert!(
                !html.contains(RETIRED_BLUE),
                "{name}: a8n-tools blue heading retired"
            );
        }

        // Sanity: the three layer tones are actually distinct from one another.
        assert_ne!(PAGE_BG, CARD_BG);
        assert_ne!(CARD_BG, FOOTER_BG);
        assert_ne!(PAGE_BG, FOOTER_BG);
    }

    /// Both billing emails build `billing_url` as `{base_url}/membership` from
    /// the shared `MEMBERSHIP_PATH` constant. `bunyip-web` mounts the member's
    /// membership and payment controls at `/membership` (not `/dashboard/membership`),
    /// so a sender that drifts onto the old path hands the user a 404.
    #[test]
    fn billing_emails_link_to_the_mounted_membership_route() {
        assert_eq!(
            MEMBERSHIP_PATH, "/membership",
            "the shared constant must match bunyip-web's mounted route"
        );

        let service = service_all_templates();
        let config = service.config();
        let expected = format!("{}{}", config.base_url, MEMBERSHIP_PATH);

        for template in ["payment_failed", "grace_period_reminder"] {
            let mut ctx = service.base_context(&config);
            ctx.insert(
                "billing_url",
                &format!("{}{}", config.base_url, MEMBERSHIP_PATH),
            );
            ctx.insert("days_remaining", &3i32);

            let (html, text) = service
                .render_template(template, &ctx)
                .unwrap_or_else(|e| panic!("{template} renders: {e:?}"));

            // Tera autoescapes `/` to `&#x2F;` inside the `.html` template's
            // `href="{{ billing_url }}"`, so the rendered href is not a raw URL.
            let expected_html = expected.replace('/', "&#x2F;");
            assert!(
                html.contains(&expected_html),
                "{template}: html must link to {expected} (autoescaped as {expected_html}), got:\n{html}"
            );
            assert!(
                text.contains(&expected),
                "{template}: text must link to {expected}, got:\n{text}"
            );
            assert!(
                !html.contains("/dashboard/membership"),
                "{template}: html must not link to the unmounted /dashboard/membership path"
            );
            assert!(
                !text.contains("/dashboard/membership"),
                "{template}: text must not link to the unmounted /dashboard/membership path"
            );
        }
    }

    /// The account-created email prompts "verify your email" only on
    /// the password path; magic-link signup verifies the address in its own flow
    /// and passes `email_verified = true` to suppress the clause. The stale
    /// "finish setting up your profile" instruction is gone from both paths (it
    /// belongs in the in-app onboarding walkthrough, not the email).
    #[test]
    fn account_created_verify_clause_tracks_signup_method() {
        let service = service_all_templates();
        let config = service.config();

        let render = |verified: bool| {
            let mut ctx = service.base_context(&config);
            ctx.insert("dashboard_url", &"http://localhost:5173/dashboard");
            ctx.insert("email_verified", &verified);
            service
                .render_template("account_created", &ctx)
                .expect("account_created renders")
        };

        let (html_pwd, text_pwd) = render(false);
        let (html_magic, text_magic) = render(true);

        for body in [&html_pwd, &text_pwd] {
            assert!(
                body.contains("verify your email"),
                "password signup keeps the verify-your-email prompt"
            );
        }
        for body in [&html_magic, &text_magic] {
            assert!(
                !body.contains("verify your email"),
                "magic-link signup suppresses the verify-your-email prompt"
            );
        }
        for body in [&html_pwd, &text_pwd, &html_magic, &text_magic] {
            assert!(
                !body.contains("finish setting up your profile"),
                "the stale profile-setup instruction is dropped on both paths"
            );
            assert!(
                body.contains("connect your first app"),
                "the actionable next step remains on both paths"
            );
        }
    }

    fn service_with_from(from_email: &str) -> EmailService {
        let config = EmailConfig {
            smtp_host: "localhost".to_string(),
            smtp_port: 587,
            smtp_tls: SmtpTls::Starttls,
            smtp_username: String::new(),
            smtp_password: String::new(),
            smtp_ehlo_name: None,
            from_email: from_email.to_string(),
            from_name: "PSA Staging".to_string(),
            base_url: "http://localhost:5173".to_string(),
            enabled: false,
            log_tokens: false,
            app_name: "PSA Staging".to_string(),
            admin_notification_emails: Vec::new(),
            support_inbox_email: None,
            imap_host: String::new(),
            imap_port: 993,
            imap_username: String::new(),
            imap_mailbox: "INBOX".to_string(),
            imap_enabled: false,
            imap_poll_secs: 60,
        };

        EmailService {
            runtime: std::sync::RwLock::new(EmailRuntime {
                transport: None,
                fallback: None,
                config,
                fallback_summary: None,
            }),
            templates: Tera::default(),
            branding: std::sync::RwLock::new(None),
            suppression: std::sync::RwLock::new(None),
        }
    }

    /// Subjects and the template `app_name` follow the branding
    /// record, not the `APP_NAME` fixed at construction. An empty record keeps
    /// the bootstrap default, so an unbranded deployment is unchanged.
    #[test]
    fn subjects_follow_the_branding_record() {
        use crate::models::branding::{BrandingCache, BrandingRow};

        let service = service_with_from("noreply@dev.example.net");
        assert_eq!(
            service.config().app_name,
            "PSA Staging",
            "no cache attached: the EmailConfig value stands"
        );

        let cache = std::sync::Arc::new(BrandingCache::new("PSA Staging"));
        service.set_branding_cache(std::sync::Arc::clone(&cache));
        assert_eq!(
            service.config().app_name,
            "PSA Staging",
            "an empty record resolves to the bootstrap default"
        );

        cache.store(&BrandingRow {
            id: 1,
            brand_name: "Acme".to_string(),
            tagline: String::new(),
            meta_description: String::new(),
            og_image_url: String::new(),
            newsletter_url: String::new(),
            theme_css: String::new(),
            theme_color_light: String::new(),
            theme_color_dark: String::new(),
            mark_updated_at: None,
            favicon_updated_at: None,
            mascot_updated_at: None,
            updated_at: Utc::now(),
            updated_by: None,
        });
        let config = service.config();
        assert_eq!(
            config.app_name, "Acme",
            "an admin rename reaches the subject"
        );
        assert_eq!(
            format!("Welcome to {}!", config.app_name),
            "Welcome to Acme!"
        );
        let ctx = service.base_context(&config);
        assert_eq!(
            ctx.get("app_name").and_then(|v| v.as_str()),
            Some("Acme"),
            "the template context carries the branded name too"
        );
    }

    /// Extract the `Message-ID` header lines from a built message's wire form.
    fn message_id_lines(email: &Message) -> Vec<String> {
        let formatted = String::from_utf8(email.formatted()).expect("message is valid UTF-8");
        formatted
            .split("\r\n")
            .filter(|line| line.starts_with("Message-ID:"))
            .map(|line| line.to_string())
            .collect()
    }

    /// Every message carries exactly one RFC 5322-compliant
    /// `Message-ID` header whose domain matches `config.from_email`.
    #[test]
    fn build_message_sets_single_message_id_with_from_domain() {
        let service = service_with_from("dmarc-reporter-staging@dev.example.net");
        let config = service.config();
        let (email, _id) = service
            .build_message(
                &config,
                "recipient@gmail.com",
                "Verify your PSA Staging email address",
                "<p>hello</p>".to_string(),
                "hello".to_string(),
                None,
                None,
            )
            .expect("message builds");

        let ids = message_id_lines(&email);
        assert_eq!(
            ids.len(),
            1,
            "expected exactly one Message-ID header, got {ids:?}"
        );

        // Header value: `Message-ID: <local@domain>` per RFC 5322 msg-id.
        let value = ids[0]
            .strip_prefix("Message-ID:")
            .expect("prefix present")
            .trim();
        assert!(
            value.starts_with('<'),
            "msg-id must start with '<': {value}"
        );
        assert!(value.ends_with('>'), "msg-id must end with '>': {value}");
        let inner = &value[1..value.len() - 1];
        let (local, domain) = inner.split_once('@').expect("msg-id has an '@'");
        assert!(!local.is_empty(), "local part is non-empty: {value}");
        assert_eq!(
            domain, "dev.example.net",
            "domain aligns with from_email: {value}"
        );
        // UUID-based local part is globally unique.
        uuid::Uuid::parse_str(local).expect("local part is a UUID");
    }

    /// Two sends produce distinct Message-IDs (globally unique per send).
    #[test]
    fn build_message_generates_unique_message_ids() {
        let service = service_with_from("noreply@dev.example.net");
        let config = service.config();
        let first = message_id_lines(
            &service
                .build_message(
                    &config,
                    "a@example.com",
                    "s",
                    "h".into(),
                    "t".into(),
                    None,
                    None,
                )
                .unwrap()
                .0,
        );
        let second = message_id_lines(
            &service
                .build_message(
                    &config,
                    "b@example.com",
                    "s",
                    "h".into(),
                    "t".into(),
                    None,
                    None,
                )
                .unwrap()
                .0,
        );
        assert_ne!(first[0], second[0], "Message-IDs must differ per send");
    }

    /// System mail carries a Reply-To pointing at the monitored
    /// support inbox when one is configured, so a reply lands where the inbound
    /// poller ingests it instead of the unattended from_email. With no support
    /// inbox set the header is absent (unchanged behaviour).
    #[test]
    fn build_message_sets_reply_to_from_support_inbox() {
        let service = service_with_from("noreply@dev.example.net");

        let mut config = service.config();
        config.support_inbox_email = None;
        let (email, _id) = service
            .build_message(
                &config,
                "u@example.com",
                "s",
                "<p>h</p>".into(),
                "h".into(),
                None,
                None,
            )
            .expect("message builds");
        let wire = String::from_utf8(email.formatted()).expect("message is valid UTF-8");
        assert!(
            !wire.contains("Reply-To:"),
            "no Reply-To header when the support inbox is unset"
        );

        let mut config = service.config();
        config.support_inbox_email = Some("support@dev.example.net".to_string());
        let (email, _id) = service
            .build_message(
                &config,
                "u@example.com",
                "s",
                "<p>h</p>".into(),
                "h".into(),
                None,
                None,
            )
            .expect("message builds");
        let wire = String::from_utf8(email.formatted()).expect("message is valid UTF-8");
        let reply_to: Vec<&str> = wire
            .split("\r\n")
            .filter(|line| line.starts_with("Reply-To:"))
            .collect();
        assert_eq!(
            reply_to.len(),
            1,
            "exactly one Reply-To header, got {reply_to:?}"
        );
        assert!(
            reply_to[0].contains("support@dev.example.net"),
            "Reply-To carries the support inbox: {:?}",
            reply_to[0]
        );
    }

    /// Threading: a reply carries In-Reply-To and References so the
    /// recipient's client threads it under the original, and build_message
    /// returns the bare Message-ID for storage on the outbound support message.
    #[test]
    fn build_message_threads_a_reply() {
        let service = service_with_from("noreply@dev.example.net");
        let config = service.config();
        let (email, message_id) = service
            .build_message(
                &config,
                "user@example.com",
                "Re: Help",
                "<p>done</p>".into(),
                "done".into(),
                Some("<welcome-1@psa.example>"),
                Some("<welcome-1@psa.example> <ack-0@psa.example>"),
            )
            .expect("message builds");
        let wire = String::from_utf8(email.formatted()).expect("message is valid UTF-8");
        assert!(
            wire.contains("In-Reply-To: <welcome-1@psa.example>"),
            "threaded reply carries In-Reply-To: {wire}"
        );
        assert!(
            wire.contains("References:") && wire.contains("<ack-0@psa.example>"),
            "threaded reply carries the References chain: {wire}"
        );
        assert!(
            !message_id.contains('<') && message_id.contains('@'),
            "returns the bare Message-ID for storage: {message_id}"
        );
    }

    /// The reset email drops the alarming "Someone asked" wording and
    /// shows the request country only when one is provided. Building the service
    /// through `EmailService::new` also proves the reworded templates parse (Tera
    /// compiles every template there).
    #[test]
    fn password_reset_email_wording_and_country_clause() {
        let service = EmailService::new(EmailConfig {
            smtp_host: "localhost".to_string(),
            smtp_port: 587,
            smtp_tls: SmtpTls::Starttls,
            smtp_username: String::new(),
            smtp_password: String::new(),
            smtp_ehlo_name: None,
            from_email: "reset@dev.example.net".to_string(),
            from_name: "PSA Staging".to_string(),
            base_url: "http://localhost:5173".to_string(),
            enabled: false,
            log_tokens: false,
            app_name: "PSA Staging".to_string(),
            admin_notification_emails: Vec::new(),
            support_inbox_email: None,
            imap_host: String::new(),
            imap_port: 993,
            imap_username: String::new(),
            imap_mailbox: "INBOX".to_string(),
            imap_enabled: false,
            imap_poll_secs: 60,
        })
        .expect("email service builds and all templates parse");
        let config = service.config();

        // With a resolved country: the "(from <country>)" clause appears.
        let mut ctx = service.base_context(&config);
        ctx.insert("reset_url", &"http://localhost/reset?token=abc");
        ctx.insert("country", &"United States");
        let (html, text) = service
            .render_template("password_reset", &ctx)
            .expect("renders with country");
        for body in [&html, &text] {
            assert!(body.contains("A password reset was requested"));
            assert!(!body.contains("Someone asked"));
            assert!(body.contains("United States"));
        }

        // Without a country (empty string): no location clause, still reworded.
        let mut ctx = service.base_context(&config);
        ctx.insert("reset_url", &"http://localhost/reset?token=abc");
        ctx.insert("country", &"");
        let (html, text) = service
            .render_template("password_reset", &ctx)
            .expect("renders without country");
        for body in [&html, &text] {
            assert!(body.contains("A password reset was requested"));
            assert!(!body.contains("Someone asked"));
            assert!(!body.contains("(from"));
        }
    }

    // ---- SMTP "Test connection" ---------------------------------

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
    use tokio::net::TcpListener;

    fn config_with_smtp(host: &str, port: u16, tls: SmtpTls) -> EmailConfig {
        EmailConfig {
            smtp_host: host.to_string(),
            smtp_port: port,
            smtp_tls: tls,
            smtp_username: "user@example.com".to_string(),
            smtp_password: "pw".to_string(),
            smtp_ehlo_name: None,
            from_email: "noreply@dev.example.net".to_string(),
            from_name: "PSA".to_string(),
            base_url: "http://localhost".to_string(),
            enabled: true,
            log_tokens: false,
            app_name: "PSA".to_string(),
            admin_notification_emails: Vec::new(),
            support_inbox_email: None,
            imap_host: String::new(),
            imap_port: 993,
            imap_username: String::new(),
            imap_mailbox: "INBOX".to_string(),
            imap_enabled: false,
            imap_poll_secs: 60,
        }
    }

    /// A display name with a comma, colon or quote (common company names like
    /// `Acme, Inc.`, `A: B`, or `"Jane" Doe`) used to break the send: the code
    /// joined the name and address into a `Name <addr>` string and parsed it,
    /// so any character RFC 5322 treats as a mailbox-list separator failed
    /// the parse and the message never left. `from_mailbox` builds the mailbox
    /// from the two parts via `Mailbox::new`, so the display name is encoded,
    /// not parsed, and these names deliver.
    #[test]
    fn a_sender_name_with_rfc5322_specials_is_accepted_as_a_display_part() {
        let cases = ["Acme, Inc.", "A: B", "\"Jane\" Doe", "Smith; Jones", "  "];
        for raw in cases {
            let mut config = config_with_smtp("localhost", 587, SmtpTls::Starttls);
            config.from_name = raw.to_string();
            let mailbox = EmailService::from_mailbox(&config)
                .expect("mailbox builds for a display name with RFC 5322 specials");
            assert_eq!(mailbox.email.to_string(), "noreply@dev.example.net");
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                assert!(
                    mailbox.name.is_none(),
                    "a blank from_name produces an address-only mailbox so no `<>` blow-up ships"
                );
            } else {
                assert_eq!(mailbox.name.as_deref(), Some(trimmed));
            }
        }
    }

    /// A malformed `from_email` still refuses the send. The old joined-text
    /// parse caught this; the new split keeps the same refusal.
    #[test]
    fn a_malformed_from_address_still_refuses() {
        let mut config = config_with_smtp("localhost", 587, SmtpTls::Starttls);
        config.from_email = "not an email".to_string();
        let err = EmailService::from_mailbox(&config)
            .expect_err("a malformed from_email must not build a mailbox");
        assert!(
            err.to_string().contains("from address"),
            "expected a from-address error, got: {err}"
        );
    }

    /// Minimal in-process SMTP relay: greets, answers EHLO with an AUTH
    /// advertisement, then accepts (235) or rejects (535) the first AUTH
    /// command before QUIT. Plaintext, so the tests exercise the AUTH
    /// classification in `authenticate` without standing up TLS. The receiver
    /// yields the EHLO command line as the relay saw it.
    async fn spawn_mock_smtp(
        accept_auth: bool,
    ) -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock smtp");
        let addr = listener.local_addr().expect("mock smtp addr");
        let (ehlo_tx, ehlo_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept mock smtp");
            let (read_half, mut write_half) = socket.into_split();
            let mut reader = TokioBufReader::new(read_half);
            let mut line = String::new();

            write_half
                .write_all(b"220 mock.local ESMTP\r\n")
                .await
                .unwrap();

            // EHLO -> multiline 250 advertising AUTH.
            reader.read_line(&mut line).await.unwrap();
            // Best-effort: the test may have dropped the receiver.
            let _ = ehlo_tx.send(line.trim().to_string());
            write_half
                .write_all(b"250-mock.local greets you\r\n250 AUTH PLAIN LOGIN\r\n")
                .await
                .unwrap();

            // First AUTH command -> accept or reject.
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let reply: &[u8] = if accept_auth {
                b"235 2.7.0 Authentication successful\r\n"
            } else {
                b"535 5.7.8 Authentication credentials invalid\r\n"
            };
            write_half.write_all(reply).await.unwrap();

            // Best-effort QUIT.
            line.clear();
            let _ = reader.read_line(&mut line).await;
            let _ = write_half.write_all(b"221 2.0.0 Bye\r\n").await;
        });
        (addr, ehlo_rx)
    }

    #[test]
    fn smtp_test_stage_as_str_is_stable() {
        assert_eq!(SmtpTestStage::Connect.as_str(), "connect");
        assert_eq!(SmtpTestStage::Tls.as_str(), "tls");
        assert_eq!(SmtpTestStage::Auth.as_str(), "auth");
    }

    /// An unconfigured host is a Connect-stage failure, not a panic or a hang.
    #[tokio::test]
    async fn test_connection_reports_connect_stage_for_empty_host() {
        let config = config_with_smtp("", 587, SmtpTls::Starttls);
        let err = EmailService::test_connection(&config)
            .await
            .expect_err("empty host must fail");
        assert_eq!(err.stage, SmtpTestStage::Connect);
        assert!(err.message.contains("not configured"), "{}", err.message);
    }

    /// AC: "An unreachable host reports a connection failure specifically."
    /// Bind then drop to get a loopback port with nothing listening.
    #[tokio::test]
    async fn test_connection_reports_connect_stage_for_unreachable_host() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let config = config_with_smtp(&addr.ip().to_string(), addr.port(), SmtpTls::Starttls);
        let err = EmailService::test_connection(&config)
            .await
            .expect_err("closed port must fail");
        assert_eq!(err.stage, SmtpTestStage::Connect);
    }

    /// AC: "A correct configuration reports success." The relay accepts AUTH.
    #[tokio::test]
    async fn authenticate_succeeds_when_relay_accepts() {
        let (addr, _ehlo) = spawn_mock_smtp(true).await;
        let hello =
            config_with_smtp(&addr.ip().to_string(), addr.port(), SmtpTls::Starttls).ehlo_name();
        let mut conn = AsyncSmtpConnection::connect_tokio1(
            addr,
            Some(Duration::from_secs(5)),
            &hello,
            None,
            None,
        )
        .await
        .expect("connect to mock relay");
        let result = EmailService::authenticate(&mut conn, "user@example.com", "correct").await;
        let _ = conn.quit().await;
        assert!(result.is_ok(), "expected auth success, got {result:?}");
    }

    /// AC: "A wrong password reports an authentication failure specifically."
    #[tokio::test]
    async fn authenticate_reports_auth_stage_when_relay_rejects() {
        let (addr, _ehlo) = spawn_mock_smtp(false).await;
        let hello =
            config_with_smtp(&addr.ip().to_string(), addr.port(), SmtpTls::Starttls).ehlo_name();
        let mut conn = AsyncSmtpConnection::connect_tokio1(
            addr,
            Some(Duration::from_secs(5)),
            &hello,
            None,
            None,
        )
        .await
        .expect("connect to mock relay");
        let err = EmailService::authenticate(&mut conn, "user@example.com", "wrong")
            .await
            .expect_err("expected auth rejection");
        let _ = conn.quit().await;
        assert_eq!(err.stage, SmtpTestStage::Auth);
        assert!(
            err.message.contains("Authentication failed"),
            "{}",
            err.message
        );
    }

    /// The configured name reaches the relay on the wire, rather
    /// than the container hostname lettre would pick by default.
    #[tokio::test]
    async fn ehlo_announces_the_configured_name_on_the_wire() {
        let (addr, ehlo) = spawn_mock_smtp(true).await;
        let mut config = config_with_smtp(&addr.ip().to_string(), addr.port(), SmtpTls::Starttls);
        config.smtp_ehlo_name = Some("mail.example.com".to_string());

        let hello = config.ehlo_name();
        let mut conn = AsyncSmtpConnection::connect_tokio1(
            addr,
            Some(Duration::from_secs(5)),
            &hello,
            None,
            None,
        )
        .await
        .expect("connect to mock relay");
        let _ = conn.quit().await;

        let line = ehlo.await.expect("mock relay recorded the EHLO command");
        assert_eq!(line, "EHLO mail.example.com");
    }

    /// Regression guard: every SMTP session this file opens
    /// announces the resolved [`EmailConfig::ehlo_name`]. lettre's default
    /// client id is the OS hostname (the container id inside a container), so
    /// it belongs only in that resolver's last fallback, never here.
    #[test]
    fn no_smtp_session_falls_back_to_the_container_hostname() {
        let src = include_str!("email.rs");
        // Split so this assertion cannot match its own needle.
        let needle = concat!("ClientId", "::default()");
        assert!(
            !src.contains(needle),
            "{needle} reappeared in email.rs: use EmailConfig::ehlo_name() instead"
        );

        // Both transport arms announce it, so every relay builder is covered.
        // The second needle covers both relay constructors, and each needle also
        // matches once inside this test, which keeps the counts balanced.
        assert_eq!(
            src.matches(".hello_name(").count(),
            src.matches("relay(&").count(),
            "every SMTP relay builder must announce the resolved EHLO name"
        );
    }

    /// A rejected send names the transport that attempted it, so an
    /// operator reading `Failed to send magic link email` can tell which relay,
    /// port, TLS mode, credential and EHLO name produced the rejection (the
    /// production symptom was a bare `500 5.5.6 Invalid challenge` with none of
    /// that). The password must never ride along into a log line. Both send
    /// paths are asserted: the shared `send_email` behind every transactional
    /// template, and `send_support_reply`.
    #[tokio::test]
    async fn a_failed_send_names_the_relay_and_never_the_password() {
        const PASSWORD: &str = "correct-horse-battery-staple";

        let mut config = config_with_smtp("relay.example.net", 2525, SmtpTls::Starttls);
        config.smtp_username = "postmaster@example.net".to_string();
        config.smtp_password = PASSWORD.to_string();
        config.smtp_ehlo_name = Some("mail.example.net".to_string());

        let service = EmailService::new(config.clone()).expect("email service builds");
        // Stand in for a relay that rejects every message (the stub fails
        // without opening a connection), so the failure path is exercised.
        service
            .runtime
            .write()
            .expect("EmailService lock poisoned")
            .transport = Some(MailTransport::Stub(AsyncStubTransport::new_error()));

        // Pick a non-reserved recipient so this test exercises
        // the transport-failure path, not the pre-transport reserved-skip
        // one. `.io` is a public TLD and `prod.example.com` is this project's
        // real deployment domain.
        let from_send_email = service
            .send_email(
                &config,
                "user@prod.example.com",
                "Your magic link",
                "<p>link</p>".to_string(),
                "link".to_string(),
            )
            .await
            .expect_err("the stub transport rejects every send");
        let from_support_reply = service
            .send_support_reply("user@prod.example.com", "Re: ticket", "body", None, None)
            .await
            .expect_err("the stub transport rejects every send");

        for (path, error) in [
            ("send_email", from_send_email),
            ("send_support_reply", from_support_reply),
        ] {
            let message = error.to_string();
            for context in [
                "relay.example.net",
                "2525",
                "Starttls",
                "postmaster@example.net",
                "mail.example.net",
            ] {
                assert!(
                    message.contains(context),
                    "{path}: send failure must name {context}, got: {message}"
                );
            }
            assert!(
                !message.contains(PASSWORD),
                "{path}: the SMTP password must never reach the error message, got: {message}"
            );
        }
    }
}
