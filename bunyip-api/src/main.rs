//! bunyip-api - Main entry point
//!
//! This is the entry point for the backend API server.

use actix_cors::Cors;
use actix_web::{web, App, HttpServer};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};
use tracing_actix_web::TracingLogger;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use bunyip_api::{
    config::{secret_env, AutoBanConfig, Config, EmailConfig, TierConfig},
    // the declared configuration provider stack the three
    // admin-managed configurations resolve through.
    config_providers::ConfigStack,
    middleware::{
        auto_ban::{self, AutoBanService},
        request_id::RequestIdMiddleware,
        AutoBanMiddleware, CspConfig, SecurityHeaders,
    },
    models::{AuditAction, CreateAuditLog, CreateUser, UserRole},
    mokosh_backup::MokoshHttpBackupAdapter,
    repositories::{
        AuditLogRepository, DownloadCacheRepository, DownloadDailyCountRepository,
        FeedbackRepository, RateLimitHistoryRepository, RateLimitRepository,
        RateLimitTrafficRepository, UserRepository,
    },
    routes,
    services::{
        stripe_settings_from_db_model, unconfigured_stripe_config, AppBackupAdapter,
        AppDownloadCache, AuthService, BackupService, DbSuppressionList, DownloadLimiter,
        EmailService, ForgejoAssetClient, GeoIpService, IpEnrichService, JwtConfig, JwtService,
        MailerRelay, MokoshBackupAdapter, PasswordService, ReleaseCache, StripeService,
        SuppressionList, TotpService, WebhookService,
    },
    version::UpdateChecker,
};
use bunyip_oci::{
    middleware::WwwAuthenticate,
    repositories::{OciBlobCacheRepository, OciPullDailyCountRepository},
    services::{BlobCache, ForgejoRegistryClient, ManifestCache, OciLimiter, OciTokenService},
};

/// The concrete blob cache: the generic dunite-oci `BlobCache` engine backed by
/// bunyip's Postgres `OciBlobCacheRepository` store.
type AppBlobCache = BlobCache<OciBlobCacheRepository>;
use bunyip_oidc::services::{oidc_keys::OidcKeySet, oidc_provider::OidcProvider};

// SPEC-9.6.11: branding refresh period
/// how often each api process re-reads the branding row. A `PUT`
/// refreshes the replica that served it in the same request; this is what makes
/// the change reach the others.
const BRANDING_REFRESH_SECS: u64 = 60;

// SPEC-9.6.6: feature-toggle refresh period
/// how often each api process re-reads `feature_toggles`.
const FEATURE_TOGGLE_REFRESH_SECS: u64 = 60;

// SPEC-9.3.5, SPEC-9.3.6: fixed pool size, not tied to worker count
/// Connections in each database pool.
///
/// Deliberately NOT a function of the actix worker count. actix opens one
/// arbiter per logical CPU, and 32 arbiters multiplexing onto 10 connections
/// sounds like a bottleneck, but a connection is held only for the duration of
/// one query: the measured cost is sub-millisecond, so throughput is bounded by
/// the query rate, not by the arbiter count. The load run in
/// `docs/api-performance-measurements.md` (32 arbiters, 250 concurrent browse
/// sessions, 406 req/s of real 200s) never took a connection out of the idle
/// queue at sample time and logged zero acquire timeouts; the pool only
/// saturated under a 6,500 req/s hammer, and even fully checked out it still
/// drained inside the 5 s `acquire_timeout`.
///
/// The upper bound is PostgreSQL's own `max_connections` (100 by default, minus
/// `superuser_reserved_connections`), shared by every api replica: bunyip-api
/// opens TWO pools of this size (the primary and the RLS `bunyip_app` pool), so
/// one replica costs `2 * DB_POOL_MAX_CONNECTIONS` and N replicas must fit under
/// that server limit. Raise this only when `acquire_timeouts` in the pool
/// samples is non-zero (enable them with `DB_POOL_METRICS_INTERVAL_SECS`), and
/// raise PostgreSQL's `max_connections` in the same change.
const DB_POOL_MAX_CONNECTIONS: u32 = 10;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load a local .env if present (dev convenience; no-op in containers that
    // inject real environment). Must run before Config::from_env().
    // SPEC-9.3.1: local .env loaded before any config read
    // a missing `.env` is the normal production case and stays
    // silent; a parse error is a real operator mistake and now reaches stderr
    // (tracing is not initialized yet, hence eprintln).
    if let Err(e) = dotenvy::dotenv() {
        if !e.not_found() {
            eprintln!(".env load failed: {e}");
        }
    }

    // Initialize tracing/logging BEFORE the config loads, so a
    // configuration failure is reported as operator-facing log lines instead of
    // vanishing: every warn/error raised while parsing the environment (missing
    // required variables, invalid TRUSTED_PROXY_CIDR entries) predates the
    // subscriber otherwise. RUST_LOG is read directly because `config.log_level`
    // does not exist yet; it is the same read.
    // SPEC-9.3.2: subscriber is up before config so config errors are logged
    let log_level = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
    // The error-log buffer is created first so the capture layer
    // can be wired into the subscriber; the same buffer is registered as app
    // data below so the admin log view can read it.
    let error_log =
        bunyip_api::error_log::ErrorLogBuffer::new(bunyip_api::error_log::DEFAULT_CAPACITY);
    init_tracing(&log_level, error_log.clone());

    // Load configuration. A missing or malformed required variable is reported
    // as one error! line per variable (all of them, in this one run) and exits
    // non-zero: an operator message, not a panic and a backtrace.
    // SPEC-2.2.1: configuration loads before any listener binds or database
    // connection opens.
    // SPEC-9.3.3: one error line per failing variable, then exit 1
    let mut config = match Config::from_env() {
        Ok(config) => config,
        Err(e) => {
            e.log_startup_report();
            error!("Refusing to start: fix the configuration errors above and restart");
            std::process::exit(1);
        }
    };

    // SPEC-9.3.4: boot banner and feature-gap warnings
    info!(
        version = env!("CARGO_PKG_VERSION"),
        environment = %config.environment,
        "Starting bunyip-api"
    );

    // One warn! per optional variable whose absence turns a feature off, from
    // the same inventory. Variables with a working default log nothing.
    bunyip_domain::config::log_feature_gaps();

    // make the trusted-proxy posture visible at boot. With no
    // trusted proxy, X-Forwarded-For is ignored and the socket peer is used - on
    // the two-hop BFF path that is the bunyip-web container, so audited-login
    // actor_ip_address, the access-log IP, and the per-IP rate-limit key are all
    // attributed to bunyip-web instead of the real browser. That is safe but
    // silent, and is the "audit records a Docker IP" symptom; surface it so a
    // misconfiguration is diagnosable from the logs rather than the data.
    // The unset case is reported once by the inventory warning above; an entry
    // that is set but unparseable is reported by `parse_trusted_proxies`.
    if config.trusts_forwarded_client_ip() {
        info!(
            trusted_proxy_cidrs = config.trusted_proxies.len(),
            "TRUSTED_PROXY_CIDR set; forwarded client IPs (audit, access log, rate limit) resolve to the real client behind a trusted proxy"
        );
    }

    // Create database connection pool
    // SPEC-9.3.5: primary pool: 10 connections, 5 s acquire timeout
    let pool = PgPoolOptions::new()
        .max_connections(DB_POOL_MAX_CONNECTIONS)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to connect to database");
            e
        })?;

    info!("Database connection pool established");

    // `bunyip-api reencrypt-secrets` rewrites every at-rest secret
    // under the current APP_ENCRYPTION_KEY and exits, so an operator decides
    // when the pass runs and can take a database backup first, paired with the `secrets-*` pre-flight family. Migrations stay owned by the server
    // path below, so a subcommand runs against the schema a running deployment
    // already has.
    // SPEC-2.2.2: a first positional argument is dispatched as a maintenance
    // subcommand and the process exits without binding either listener below.
    // SPEC-9.3.7: subcommands run against the already-migrated schema
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(subcommand) = args.first() {
        return run_subcommand(subcommand, &args[1..], &pool, &config).await;
    }

    // heal the in-place-edited migration checksums before the
    // migrator's immutability check would abort on databases that applied the
    // pre-edit bodies. No-op on fresh and already-healed databases.
    // SPEC-9.4.1: fixed pre-migration order; any failure aborts
    bunyip_api::migrate_reconcile::reconcile_legacy_migration_checksums(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to reconcile legacy migration checksums");
            e
        })?;

    // deliver the application_entitlements_source_check guard that
    // 20260605000010's in-place edit added but the reconcile above never
    // retro-applies, so 20260802000010's bare DROP CONSTRAINT does not abort
    // startup on databases that applied the pre-edit body. No-op elsewhere.
    bunyip_api::migrate_reconcile::backfill_entitlement_source_check(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to backfill entitlement source-check constraint");
            e
        })?;

    // create the `bunyip_app` role shell BEFORE migrations so a
    // migration GRANT that names it finds the role. The full-provisioning step
    // below is gated on BUNYIP_APP_PASSWORD and runs AFTER migrations, so a
    // deployment that leaves the password unset (staging staging-host, prod prod-host)
    // would otherwise fail every migration that touches the role.
    bunyip_api::db::ensure_app_role_shell(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to bootstrap bunyip_app role shell");
            e
        })?;

    // Run database migrations
    // SPEC-2.2.3: migrations run before the RLS role is fully provisioned and
    // before either listener in SPEC-2.2.4 binds; a failure here aborts
    // startup non-zero.
    info!("Running database migrations...");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| {
            error!(error = %e, "Failed to run database migrations");
            e
        })?;

    info!("Database migrations completed successfully");

    // provision the unprivileged `bunyip_app` (NOSUPERUSER
    // NOBYPASSRLS) role that activates the per-user RLS policies.
    // Runs AFTER migrations so the GRANT-on-all-tables covers every table the
    // migrations just created; idempotent, so it is safe to run every boot. The
    // primary `pool` connects as the DB owner/superuser (`bunyip`), which can
    // CREATE ROLE, so no separate admin connection is needed. Gated on
    // BUNYIP_APP_PASSWORD: unset means the role is not managed here and the app
    // pool below falls back to the primary pool (RLS no-op).
    // SPEC-9.4.9: role provisioning is gated on BUNYIP_APP_PASSWORD
    if let Some(app_password) = config.app_password.as_deref() {
        bunyip_api::db::provision_app_role(&pool, app_password)
            .await
            .map_err(|e| {
                error!(error = %e, "Failed to provision the bunyip_app RLS role");
                e
            })?;
    } else {
        info!("BUNYIP_APP_PASSWORD unset; skipping bunyip_app role provisioning");
    }

    // the self-service pool for per-user row level security. When
    // APP_DATABASE_URL is set it connects as the unprivileged NOBYPASSRLS
    // `bunyip_app` role so the `user_isolation` policy actually constrains
    // self-service reads; when unset it reuses the primary pool (RLS is then a
    // runtime no-op, because the primary role bypasses it). Either way the
    // rerouted handlers open transactions via `db::begin_with_user`, so the
    // fallback is safe. Built AFTER provisioning so the role exists before the
    // pool connects as it.
    // SPEC-9.4.12: separate RLS pool only when APP_DATABASE_URL is set
    let app_pool = match config.app_database_url.as_deref() {
        Some(url) => {
            let p = PgPoolOptions::new()
                .max_connections(DB_POOL_MAX_CONNECTIONS)
                .acquire_timeout(Duration::from_secs(5))
                .connect(url)
                .await
                .map_err(|e| {
                    error!(error = %e, "Failed to connect to the bunyip_app (RLS) database pool");
                    e
                })?;
            info!("Self-service RLS pool established (APP_DATABASE_URL, NOBYPASSRLS role)");
            p
        }
        None => {
            // The reason and the remedy come from the env inventory warning
            // emitted at boot, so this branch stays silent.
            pool.clone()
        }
    };
    // opt-in pool sampling for a load run. The RLS pool is only
    // sampled when it is a pool of its own; when APP_DATABASE_URL is unset it
    // is a clone of the primary and a second line would double-count it.
    // SPEC-9.4.13: a shared pool is sampled once
    let mut sampled = vec![("primary", pool.clone())];
    if config.app_database_url.is_some() {
        sampled.push(("rls", app_pool.clone()));
    }
    bunyip_api::db_metrics::spawn_sampler(sampled);

    let app_pool = bunyip_api::db::AppPool(app_pool);

    // Seed default admin if SETUP_DEFAULT_ADMIN is set and no admin exists.
    // secret_env supports both the plain env var (dev) and the
    // SETUP_DEFAULT_ADMIN_FILE compose secret (production), and treats empty
    // values as unset.
    // SPEC-9.5.1, SPEC-9.5.2: seed the first admin only when none exists
    if let Some(setup_admin) = secret_env("SETUP_DEFAULT_ADMIN") {
        let admin_emails = UserRepository::find_admin_emails(&pool).await?;
        if admin_emails.is_empty() {
            // SPEC-9.5.3: malformed value is a fatal config error
            let Some((email, password)) = setup_admin.split_once(':') else {
                fatal_config_error(
                    "SETUP_DEFAULT_ADMIN",
                    "the value is not in the required `email:password` format, so no bootstrap \
                     admin can be seeded",
                    "Set SETUP_DEFAULT_ADMIN (or the setup_default_admin secret file) to \
                     `email:password`, or unset it and use BOOTSTRAP_ADMIN_EMAIL instead.",
                );
            };

            let email = email.trim();
            let password = password.trim();

            // Exempt from the argon2_offload rule: this runs once
            // at startup, before the server binds, so there is no worker
            // arbiter to block.
            let password_service = PasswordService::new();
            let password_hash = password_service.hash(password)?;

            let user = UserRepository::create(
                &pool,
                CreateUser {
                    email: email.to_string(),
                    password_hash: Some(password_hash),
                    role: UserRole::Admin,
                },
            )
            .await?;

            // this IS the first setup account, so it carries the
            // super-admin flag. Without it a deployment seeded this way would
            // have no account able to manage rate limits or IP bans (the
            // migration backfill runs before any user exists, and the
            // bootstrap-email promotion is inert once an admin exists).
            UserRepository::set_super_admin(&pool, user.id, true).await?;

            info!(
                user_id = %user.id,
                email_domain = user.email.rsplit_once('@').map(|(_, d)| d).unwrap_or(user.email.as_str()),
                "Default admin user created from SETUP_DEFAULT_ADMIN",
            );
        } else {
            info!("Admin user(s) already exist, skipping SETUP_DEFAULT_ADMIN");
        }
    }

    // Register the browser SPA OIDC clients with redirect/post-logout/audience
    // values correct for THIS environment. The static migration
    // 20260603000010 seeds env-blind staging (prod.example.com) URIs that break the
    // PKCE flow on every other host; this env-driven startup upsert is
    // authoritative and self-healing, correcting the stale row in place. Each
    // client is env-gated: unset vars -> skip + log (mirrors SETUP_DEFAULT_ADMIN).
    // SPEC-9.5.8: two fixed SPA clients, env-reconciled
    // Seeds mirror the migrations the startup reconciler races against:
    // 20260603000010 for the two SPA rows, 20260926000040 for mokosh-apps'
    // backchannel URI. When the operator has set no env override AND the row
    // still matches these seeds exactly, the a8n seed is cleared.
    upsert_spa_oidc_client(
        &pool,
        "b0000000-0000-4000-8000-000000000002",
        "mokosh-apps",
        "MOKOSH_APPS_REDIRECT_URIS",
        "MOKOSH_APPS_POST_LOGOUT_REDIRECT_URIS",
        "MOKOSH_APPS_AUDIENCE",
        "MOKOSH_APPS_BACKCHANNEL_LOGOUT_URI",
        &["https://msp.prod.example.com/auth/callback"],
        &["https://msp.prod.example.com"],
        "https://api.msp.prod.example.com",
        Some("https://api.msp.prod.example.com/api/v1/bunyip/oauth2/backchannel-logout"),
    )
    .await?;
    upsert_spa_oidc_client(
        &pool,
        "b0000000-0000-4000-8000-000000000003",
        "drillmark",
        "DRILLMARK_REDIRECT_URIS",
        "DRILLMARK_POST_LOGOUT_REDIRECT_URIS",
        "DRILLMARK_AUDIENCE",
        "DRILLMARK_BACKCHANNEL_LOGOUT_URI",
        &["https://drillmark.prod.example.com/auth/callback"],
        &["https://drillmark.prod.example.com"],
        "https://api.drillmark.prod.example.com",
        None,
    )
    .await?;

    // Reconcile the lets-chat confidential RP for THIS environment.
    // The static migration 20260618032217 seeds env-blind staging
    // (chat.prod.example.com) redirect/audience that break the auth-code flow on
    // every other host - the same class the earlier SPA client fix addressed
    // above, which lets-chat was never added to. Confidential variant so each
    // environment can also pin a dedicated client secret.
    upsert_lets_chat_oidc_client(&pool).await?;

    // populate `applications.webhook_url` for the mokosh row from
    // env. The seed migration 20260603000020_seed_mokosh_hosted_application
    // inserted the row without a webhook_url, so `fan_out_account_deleted`
    // (bunyip-api/src/handlers/user.rs:713) skipped every dispatch to mokosh
    // and the account_deleted event never left bunyip. Staging and prod hit
    // different receiver hosts (`api.msp.prod.example.com` vs `api.msp.psa.example`),
    // so a per-env migration cannot cover both; the URL is env-driven, the
    // same pattern the OIDC-client upserts above use for their per-env values.
    upsert_mokosh_webhook_url(&pool).await?;

    // First slice: let the per-deployment release-notes URLs for
    // the two hosted applications be set from env, so the seeded Forgejo
    // links in migration 20260713000020 do not force a fork of that
    // migration for a self-hoster whose releases live elsewhere.
    upsert_application_release_notes_urls(&pool).await?;

    // Second slice: the hosted-application `subdomain` column
    // (migrations 20260603000020 / 20260604000010 seed 'msp' / 'drillmark',
    // both prod.example.com defaults). Overwrite from env when set; otherwise NULL
    // the row when it still matches the a8n seed, so a fresh self-hoster boots
    // with no bogus launch tile linking to someone else's host.
    upsert_hosted_application_subdomains(&pool).await?;

    // Test database connection
    // SPEC-9.4.14: post-reconcile health check
    sqlx::query("SELECT 1").execute(&pool).await.map_err(|e| {
        error!(error = %e, "Database health check failed");
        e
    })?;

    info!("Database health check passed");

    // Initialize JWT service. secret_env reads JWT_SECRET_FILE (compose
    // secret) or JWT_SECRET (dev .env); empty counts as unset, so an
    // unconfigured production deployment fails fast here.
    // SPEC-9.6.1: production requires the secret; dev uses a placeholder
    let jwt_secret = secret_env("JWT_SECRET").unwrap_or_else(|| {
        if config.is_production() {
            // Unreachable in practice: the startup audit already
            // refused to build this Config. Kept as the defence in depth, and
            // reported the same way: an operator message, not a panic.
            fatal_config_error(
                "JWT_SECRET",
                "no signing key for session access/refresh tokens",
                "Set JWT_SECRET_FILE=/run/secrets/jwt_secret (compose) or JWT_SECRET (dev .env).",
            );
        }
        "development-secret-key-min-32-chars-long!".to_string()
    });
    let mut jwt_config = JwtConfig::from_secret(&jwt_secret, &config.app_name);
    // cookie-session token lifetimes. Access token 30 min. The
    // refresh JWT exp is set to the longest cap (30 days) so it never expires
    // before the DB/cookie deadline, which is what enforces the real 1-day /
    // 30-day-"remember me" lifetime (see AuthService::refresh_absolute_ttl).
    jwt_config.access_token_expiry = chrono::Duration::minutes(30);
    jwt_config.refresh_token_expiry = chrono::Duration::days(30);
    let jwt_service = Arc::new(JwtService::new(jwt_config.clone()));

    info!("JWT service initialized");

    // dedicated HMAC-SHA256 signing secret for outbound webhook
    // dispatches (account_deleted, maintenance_change, active_change). Before
    // this the WebhookService reused JWT_SECRET, which forced every RP that
    // verifies a bunyip webhook to hold bunyip's access-token signing key -
    // a far too broad grant. Now the shared secret is scoped to webhook
    // verification only; mokosh-server holds the matching value in its
    // BUNYIP_WEBHOOK_SECRET (mokosh-server/src/main.rs `resolve_secret`
    // path). Same file-or-env resolution as JWT_SECRET so a compose deploy
    // reads BUNYIP_WEBHOOK_SIGNING_SECRET_FILE, a dev .env reads
    // BUNYIP_WEBHOOK_SIGNING_SECRET. Production fails to boot if unset;
    // dev/test falls back to a stable placeholder.
    // SPEC-9.6.2: webhook key is separate from the JWT key
    let webhook_signing_secret = secret_env("BUNYIP_WEBHOOK_SIGNING_SECRET").unwrap_or_else(|| {
        if config.is_production() {
            // Unreachable in practice (the startup audit already refused this
            // Config); reported as an operator message, never a panic.
            fatal_config_error(
                "BUNYIP_WEBHOOK_SIGNING_SECRET",
                "no HMAC key for outbound webhook dispatches",
                "Set BUNYIP_WEBHOOK_SIGNING_SECRET_FILE=/run/secrets/webhook_signing_secret \
                 (compose) or BUNYIP_WEBHOOK_SIGNING_SECRET (dev .env); `just init-secrets` \
                 generates the secret file.",
            );
        }
        "development-webhook-signing-secret-change-in-production".to_string()
    });

    // resolve the tier configuration through the declared provider
    // stack (database, then file, then environment). The old
    // `has_db_overrides` branch is gone: an empty database provider resolves to
    // exactly what the deployment providers alone resolve, so the branch decided
    // nothing and only hid the precedence.
    // SPEC-9.6.3: database, file, environment provider stack
    let tier_config = {
        use bunyip_api::repositories::TierConfigRepository;
        let row = match TierConfigRepository::get(&pool).await {
            Ok(row) => Some(row),
            Err(e) => {
                // Never silent: an unreadable row means the admin-managed values
                // are NOT in force, which an operator must be able to see.
                error!(error = %e, "tier_config could not be read; resolving the tier configuration from the file and environment providers alone");
                None
            }
        };
        let database = match row.as_ref().map(TierConfig::database_provider).transpose() {
            Ok(provider) => provider.unwrap_or_default(),
            Err(failure) => fatal_config_error(failure.var, &failure.reason, &failure.remedy),
        };
        let stack = ConfigStack::with_database(database);
        stack.log_shadowed_providers();
        TierConfig::resolve(&stack, row.as_ref())
    };
    let tier_config = Arc::new(std::sync::RwLock::new(tier_config));

    // a failed first read leaves every feature OFF; the refresh task retries.
    // SPEC-9.6.5: failed first read leaves every feature off
    let feature_toggles: bunyip_api::feature_toggles::FeatureToggleSnapshot = Arc::default();
    match bunyip_api::repositories::FeatureToggleRepository::load(&pool).await {
        Ok(toggles) => {
            info!(features = ?toggles.as_map(), "Feature toggles loaded");
            *feature_toggles.write().unwrap_or_else(|e| e.into_inner()) = toggles;
        }
        Err(e) => error!(
            error = %e,
            "feature_toggles could not be read; every feature stays off until the next refresh"
        ),
    }
    {
        // SPEC-9.6.6: periodic toggle refresh, first tick skipped
        let snapshot = Arc::clone(&feature_toggles);
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval(std::time::Duration::from_secs(FEATURE_TOGGLE_REFRESH_SECS));
            ticker.tick().await; // the first tick fires immediately; skip it.
            loop {
                ticker.tick().await;
                bunyip_api::handlers::admin_feature_toggles::refresh_snapshot(&pool, &snapshot)
                    .await;
            }
        });
    }

    // the URL health worker. Flag-gated inside the worker on
    // `url_health_enabled`; off means the ticker fires and does nothing.
    {
        let interval_secs = std::env::var("URL_HEALTH_CHECK_INTERVAL_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(bunyip_domain::services::url_health::DEFAULT_CHECK_INTERVAL_SECS);
        let policy = bunyip_domain::services::url_health::WorkerPolicy {
            interval: std::time::Duration::from_secs(
                bunyip_domain::services::url_health::clamp_interval(interval_secs),
            ),
            ..bunyip_domain::services::url_health::WorkerPolicy::default()
        };
        bunyip_domain::services::url_health::spawn(
            pool.clone(),
            Arc::clone(&feature_toggles),
            policy,
        );
    }

    // ONE at-rest key set (APP_ENCRYPTION_KEY, plus any
    // APP_ENCRYPTION_KEY_PREV entries for the rotation / consolidation window)
    // guards the TOTP secrets, the Stripe secrets and the SMTP password.
    let app_key_set = config.app_key_set();

    // read every governed integration secret from the ONE provider
    // SECRETS_STORAGE declares, and enforce that declaration. The old
    // three-level precedence chain (DB row, then the env slot, then a
    // conditional Infisical fetch that filled the slot only when it was empty)
    // is gone: which copy is live is now the operator's declaration.
    //
    // Infisical is contacted only when it IS the declared provider, so `database`
    // and `environment` deployments keep the property that Infisical is never a
    // boot dependency. In `infisical` mode the read is deliberately fail-closed.
    // SPEC-9.6.7: Infisical is contacted only when declared
    let infisical_probe =
        if config.secrets_provider == bunyip_api::config::SecretsProvider::Infisical {
            bunyip_api::secrets::InfisicalProbe::Inspect
        } else {
            bunyip_api::secrets::InfisicalProbe::Skip
        };
    let secret_survey =
        bunyip_api::secrets::survey(&pool, &config, &app_key_set, infisical_probe).await?;
    let fatal_secret_reports = bunyip_api::secrets::enforce(&secret_survey);
    if !fatal_secret_reports.is_empty() {
        for report in &fatal_secret_reports {
            error!(env_var = "SECRETS_STORAGE", "{report}");
        }
        error!("Refusing to start: fix the secrets-provider errors above and restart");
        std::process::exit(1);
    }
    info!(
        secrets_provider = %config.secrets_provider,
        "Governed integration secrets resolved from the declared provider"
    );
    // The env-fallback EmailConfig carries the same resolved password, so both
    // branches below agree on the one provider's value.
    // SPEC-9.6.8: one provider value feeds both email config branches
    let smtp_password = secret_survey
        .value(bunyip_api::config::GovernedSecret::SmtpPassword)
        .map(str::to_string);
    config.email.smtp_password = smtp_password.clone().unwrap_or_default();

    // the admin-managed branding record, cached process-wide.
    // `APP_NAME` is only the bootstrap default for a database that has never
    // been branded. A read failure is logged with its cause and leaves the
    // bootstrap default in place (the api must still boot without a brand); the
    // refresh task below retries on its interval.
    // SPEC-9.6.10: APP_NAME is only the bootstrap default
    let branding_cache = Arc::new(bunyip_api::models::BrandingCache::new(
        config.app_name.clone(),
    ));
    match bunyip_api::repositories::BrandingRepository::get(&pool).await {
        Ok(row) => {
            let resolved = branding_cache.store(&row);
            info!(brand_name = %resolved.brand_name, "Branding loaded");
        }
        Err(e) => {
            error!(
                error = %e,
                "Failed to load the branding record; serving the APP_NAME bootstrap default until \
                 the next refresh"
            );
        }
    }
    {
        // Refresh on a TTL as well as on PUT: a save reaches only the replica
        // that served it, so every other process picks the change up here.
        // SPEC-9.6.11: keep last good value on a failed refresh
        let cache = Arc::clone(&branding_cache);
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval(std::time::Duration::from_secs(BRANDING_REFRESH_SECS));
            ticker.tick().await; // the first tick fires immediately; skip it.
            loop {
                ticker.tick().await;
                match bunyip_api::repositories::BrandingRepository::get(&pool).await {
                    Ok(row) => {
                        cache.store(&row);
                    }
                    // Keep the last good value rather than flipping the product
                    // name back to the bootstrap default on a transient error.
                    Err(e) => tracing::warn!(
                        error = %e,
                        "Branding refresh failed; keeping the last loaded values"
                    ),
                }
            }
        });
    }

    // poll the support IMAP mailbox and ingest replies into the
    // support queue. Always spawned; it re-reads the config each tick and
    // no-ops while IMAP is disabled or unconfigured.
    // SPEC-9.7.18: always spawned; no-ops while IMAP is off
    bunyip_api::support_ingest::spawn(pool.clone(), config.clone(), app_key_set.clone());

    // Initialize Email service: non-secret settings prefer the DB row (admin
    // UI) and fall back to the environment; the SMTP password
    // comes from the declared provider alone. The auth service (built
    // below) also holds the email service for login-location alerts,
    // so email is wired ahead of auth.
    // SPEC-9.6.3: same provider stack as tier config
    let email_config = {
        use bunyip_api::repositories::EmailConfigRepository;
        let row = match EmailConfigRepository::get(&pool).await {
            Ok(row) => Some(row),
            Err(e) => {
                error!(error = %e, "email_config could not be read; resolving the email configuration from the file and environment providers alone");
                None
            }
        };
        let database = match row.as_ref().map(EmailConfig::database_provider).transpose() {
            Ok(provider) => provider.unwrap_or_default(),
            Err(failure) => fatal_config_error(failure.var, &failure.reason, &failure.remedy),
        };
        let stack = ConfigStack::with_database(database);
        stack.log_shadowed_providers();
        EmailConfig::resolve(&stack, smtp_password, config.is_production())
    };
    // a production deployment must not run with email disabled,
    // even when the effective config is resolved from the DB. The disabled path
    // suppresses transactional mail (magic links, resets), breaking auth flows.
    // SPEC-9.6.9: production must be able to send mail
    if config.is_production() && !email_config.enabled {
        fatal_config_error(
            "SMTP_HOST",
            "email is disabled in a production deployment (resolved from the DB email_config row \
             plus the environment), so magic links and password resets are never delivered",
            "Configure SMTP on the admin Email page, or set SMTP_HOST / EMAIL_ENABLED in the api \
             environment.",
        );
    }
    let email_enabled = email_config.enabled;
    // in production, a failed EmailService::new used to fall
    // through to new_dev() and ship a silent-mail server; the sibling
    // `email_config.enabled` check above is already fatal on disabled
    // email, so a construction failure must be fatal for the same reason.
    // Dev / staging keep the new_dev() fallback so a local box without a
    // real SMTP still boots.
    let is_prod = config.is_production();
    // load the optional operator-set secondary SMTP transport
    // from `SMTP_FALLBACK_*`. `None` is the normal "no fallback configured"
    // state and keeps today's single-transport behaviour.
    let smtp_fallback = bunyip_domain::config::SmtpFallbackConfig::from_env().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "SMTP_FALLBACK_* config could not be loaded; running without a fallback relay");
        None
    });
    if smtp_fallback.is_some() {
        tracing::info!("SMTP fallback transport is configured");
    }
    // SPEC-9.7.1: suppression list guards every send path
    let email_service = Arc::new(
        EmailService::new_with_fallback(email_config, smtp_fallback).unwrap_or_else(|e| {
            if is_prod {
                fatal_config_error(
                    "SMTP_HOST",
                    &format!(
                        "EmailService could not be constructed in a production deployment: {e}"
                    ),
                    "Review the SMTP credentials on the admin Email page or in the api environment.",
                );
            }
            tracing::warn!(error = %e, "Failed to initialize email service, using dev mode");
            EmailService::new_dev()
        }),
    );

    // subjects and the template `app_name` follow the branding
    // record from here on, so an admin rename lands without a restart.
    email_service.set_branding_cache(Arc::clone(&branding_cache));

    info!(enabled = email_enabled, "Email service initialized");

    // shared MX-record resolver for the feedback spam gate.
    // One instance per worker arena; the internal cache lives for the process
    // lifetime and amortizes repeat lookups during a spam burst. The lookup
    // itself has a short per-call timeout and fails open, so a transient DNS
    // outage never drops real feedback.
    // SPEC-9.7.2: shared MX resolver for the feedback spam gate
    let mx_resolver: Arc<dyn bunyip_api::handlers::mx_check::MxResolver> =
        Arc::new(bunyip_api::handlers::mx_check::HickoryMxResolver::new());

    // the send-only relay other apps in the suite call,
    // reading the shared `mailer_suppressions` table before every send. The same
    // store is handed to the feedback-webhook handler below, so the read on the
    // send path and the write on the bounce/complaint path share one list.
    let suppression: Arc<dyn SuppressionList> = Arc::new(DbSuppressionList::new(pool.clone()));
    // the same list the relay's own pre-check reads is attached to
    // EmailService's shared send choke point, so every OTHER send path (magic
    // links, password resets, receipts, ...) is guarded too, not only the
    // mailer relay.
    email_service.set_suppression_list(Arc::clone(&suppression));
    let mailer_relay = Arc::new(MailerRelay::new(
        Arc::clone(&email_service),
        Arc::clone(&suppression),
    ));

    // the shared HMAC secret the bounce/complaint feedback webhook is
    // signed with. Absent means the endpoint fails closed (it cannot verify a
    // signature, so it trusts nothing); `log_feature_gaps` warns once at boot.
    // SPEC-9.7.2: absent secret makes the feedback webhook fail closed
    let mailer_webhook_secret = secret_env("MAILER_WEBHOOK_SECRET");

    // IP -> country resolver for login-location alerts. Optional:
    // when IP2LOCATION_DB_PATH is unset or the .BIN fails to load, geoip stays
    // None and the alerts silently disable. Login is never blocked either way.
    // SPEC-9.7.3: optional dataset; load failure never blocks login
    let geoip = match config.ip2location_db_path.as_deref() {
        Some(path) => match GeoIpService::new(path) {
            Ok(svc) => {
                info!(path = %path, "GeoIP (IP2Location) service initialized");
                Some(Arc::new(svc))
            }
            Err(e) => {
                tracing::warn!(path = %path, error = %e, "Failed to load IP2Location DB; login-location alerts disabled");
                None
            }
        },
        None => {
            info!("IP2LOCATION_DB_PATH unset; login-location alerts disabled");
            None
        }
    };

    // IP -> ASN / VPN enrichment for the admin abuse surfaces.
    // Optional and independent of geoip: when IP2PROXY_DB_PATH is unset or the
    // .BIN fails to load, ip_enrich stays None and the admin enrichment endpoint
    // reports "no enrichment". The signal is advisory only and never gates a
    // request, so a missing dataset degrades cleanly.
    let ip_enrich: Option<Arc<IpEnrichService>> = match config.ip2proxy_db_path.as_deref() {
        Some(path) => match IpEnrichService::new(path) {
            Ok(svc) => {
                info!(path = %path, "IP enrichment (IP2Proxy) service initialized");
                Some(Arc::new(svc))
            }
            Err(e) => {
                tracing::warn!(path = %path, error = %e, "Failed to load IP2Proxy DB; IP enrichment disabled");
                None
            }
        },
        None => {
            info!("IP2PROXY_DB_PATH unset; IP enrichment disabled");
            None
        }
    };

    // keeps account holders on Mirzam's lists, off the request
    // path. Inert while the integration is off or incomplete.
    // SPEC-9.7.4: sync handle shared with auth and handlers
    let mirzam_sync =
        bunyip_api::mirzam_sync::mirzam_sync(pool.clone(), config.clone(), app_key_set.clone());

    // Initialize Auth service
    // SPEC-9.7.5: auth service wiring
    let auth_service = Arc::new(
        AuthService::new(
            pool.clone(),
            (*jwt_service).clone(),
            tier_config.clone(),
            config.bootstrap_admin_email.clone(),
            email_service.clone(),
            geoip,
            config.login_approval_enabled,
            config.country_allow.clone(),
            config.country_deny.clone(),
        )
        .with_mirzam_sync(mirzam_sync.clone()),
    );

    info!("Auth service initialized");

    // the non-secret Stripe settings (app tag, checkout URLs, trial
    // length) still come from the `stripe_config` row, but the two secrets come
    // from the declared provider alone.
    // SPEC-9.7.6: non-secret columns from row, secrets from provider
    let stripe_config = {
        use bunyip_api::config::GovernedSecret;
        use bunyip_api::repositories::StripeConfigRepository;
        // A row read failure is reported before it degrades to "Stripe
        // disabled", so a broken query never reads as an unconfigured account.
        let row = match StripeConfigRepository::get(&pool).await {
            Ok(row) => Some(row),
            Err(e) => {
                error!(error = %e, "Failed to read stripe_config; starting with Stripe disabled");
                None
            }
        };
        let secret_key = secret_survey.value(GovernedSecret::StripeSecretKey);
        match (&row, secret_key) {
            (Some(row), Some(secret_key)) => {
                // The non-secret columns come from the row in every mode; the
                // two secrets come from the declared provider alone.
                let mut cfg = stripe_settings_from_db_model(row);
                cfg.secret_key = secret_key.to_string();
                cfg.webhook_secret = secret_survey
                    .value(GovernedSecret::StripeWebhookSecret)
                    .map(str::to_string)
                    .unwrap_or(unconfigured_stripe_config().webhook_secret);
                info!(
                    secrets_provider = %config.secrets_provider,
                    "Stripe service initialized with secrets from the declared provider"
                );
                cfg
            }
            _ => {
                info!(
                    "No Stripe secret key in the declared provider; starting with Stripe disabled"
                );
                unconfigured_stripe_config()
            }
        }
    };
    let stripe_service = Arc::new(StripeService::new(stripe_config));

    info!("Stripe service initialized");

    // warn loudly when Stripe is wired (real secret key) but no
    // webhook signing secret is configured. The webhook handler fails closed
    // in this state, so events will be rejected until a real webhook signing
    // secret is saved.
    // SPEC-9.7.7: webhook endpoint fails closed in this state
    if stripe_service.is_configured() && !stripe_service.webhook_secret_configured() {
        tracing::warn!(
            "Stripe secret key is configured but the webhook signing secret is unset or the \
             placeholder; the Stripe webhook endpoint will REJECT all events until a real \
             webhook signing secret is saved on the admin Stripe page. Forged-event protection \
             is fail-closed."
        );
    }

    // Initialize Forgejo download services (optional - degrade gracefully when unconfigured).
    // The mechanism comes from the dunite-download engine; bunyip supplies the
    // Postgres-backed store (DownloadCacheRepository) and counter
    // (DownloadDailyCountRepository) adapters.
    // SPEC-9.7.8: downloads degrade when Forgejo is unconfigured
    let forgejo_client = config.download.forgejo_base_url.as_ref().and_then(|base| {
        config
            .download
            .forgejo_api_token
            .as_ref()
            .map(|token| Arc::new(ForgejoAssetClient::new(base.clone(), token.clone())))
    });

    let release_cache = forgejo_client
        .clone()
        .map(|c| Arc::new(ReleaseCache::new(c, config.download.release_cache_ttl_secs)));

    // keeps the public /v1/pricing page off Stripe's API on every
    // visit. Invalidated whenever an admin saves tier config.
    let pricing_cache = Arc::new(bunyip_api::handlers::PricingCache::new(
        bunyip_api::handlers::PRICING_CACHE_TTL_SECS,
    ));

    let download_cache: Option<Arc<AppDownloadCache>> = forgejo_client.clone().map(|c| {
        let store = Arc::new(DownloadCacheRepository::new(pool.clone()));
        Arc::new(AppDownloadCache::new(
            c,
            &config.download.cache_dir,
            config.download.cache_max_bytes,
            store,
        ))
    });

    if let Some(cache) = &download_cache {
        if let Err(e) = cache.ensure_dir().await {
            tracing::warn!(error = %e, "failed to create download cache dir");
        }
    }

    // Durable per-user daily counter used by the download limiter.
    let download_counter = Arc::new(DownloadDailyCountRepository::new(pool.clone()));

    let download_limiter = Arc::new(DownloadLimiter::new(
        config.download.concurrency_per_user,
        config.download.daily_limit_per_user,
    ));

    info!(
        enabled = config.download.enabled(),
        cache_dir = %config.download.cache_dir,
        "Download service initialized"
    );

    // Initialize OCI registry services (optional - degrade gracefully when Forgejo is unconfigured)
    // SPEC-9.7.9: OCI degrades when Forgejo is unconfigured
    let forgejo_registry_client: Option<Arc<ForgejoRegistryClient>> =
        config.download.forgejo_base_url.as_ref().and_then(|base| {
            config
                .download
                .forgejo_api_token
                .as_ref()
                .map(|token| Arc::new(ForgejoRegistryClient::new(base.clone(), token.clone())))
        });

    let manifest_cache: Option<Arc<ManifestCache>> = forgejo_registry_client
        .as_ref()
        .map(|_| Arc::new(ManifestCache::new(config.oci.manifest_cache_ttl_secs)));

    // Blob cache persistence adapter - the dunite-oci engine is generic over a
    // `BlobStore`; bunyip implements it with `OciBlobCacheRepository` over Postgres.
    let blob_cache: Option<Arc<AppBlobCache>> = forgejo_registry_client.clone().map(|c| {
        let store = Arc::new(OciBlobCacheRepository::new(pool.clone()));
        Arc::new(BlobCache::new(
            c,
            &config.oci.blob_cache_dir,
            config.oci.blob_cache_max_bytes,
            store,
        ))
    });

    if let Some(bc) = &blob_cache {
        if let Err(e) = bc.ensure_dir().await {
            tracing::warn!(error = %e, "failed to create oci blob cache dir");
        }
    }

    // Daily pull counter persistence adapter used by the OCI registry server.
    let oci_pull_counter = Arc::new(OciPullDailyCountRepository::new(pool.clone()));

    // SPEC-9.7.10: OCI limiter and token service
    let oci_limiter = Arc::new(OciLimiter::new(
        config.oci.concurrent_manifests_per_user,
        config.oci.pulls_per_user_per_day,
    ));
    let oci_token_service = Arc::new(OciTokenService::new(&jwt_config, config.oci.token_ttl_secs));

    // Fail fast on a registry config that can never work (malformed realm).
    // Misconfiguration here otherwise only surfaces as opaque docker-login
    // failures on the client side.
    if config.oci.enabled {
        // SPEC-9.7.10: malformed realm fails fast at boot
        if let Err(e) = config.oci.validate() {
            anyhow::bail!("invalid OCI registry configuration: {e}");
        }
    }

    info!(
        enabled = config.oci.enabled,
        port = config.oci.port,
        "OCI registry service initialized"
    );

    // Initialize TOTP service
    // SPEC-9.7.11: TOTP service with branded issuer
    let totp_service = Arc::new(TotpService::new(
        app_key_set.clone(),
        config.app_name.clone(),
        pool.clone(),
    ));

    // new enrolments are stamped with the branded issuer. Existing
    // `user_totp` rows keep the label they were created with and are not
    // migrated: the issuer is part of the QR payload only, never of the code.
    totp_service.set_branding_cache(Arc::clone(&branding_cache));

    info!("TOTP service initialized");

    // Initialize webhook service
    // signed with the dedicated `BUNYIP_WEBHOOK_SIGNING_SECRET`
    // loaded above, NOT with `JWT_SECRET`. Rotating JWT_SECRET no longer
    // breaks webhook verification on the receiving RP, and a compromised
    // webhook secret does not let an attacker mint bunyip access tokens.
    let webhook_service = Arc::new(WebhookService::new(webhook_signing_secret));

    info!("Webhook service initialized");

    // in-process event bus for SSE fan-out. Mutation handlers
    // publish; the /v1/events SSE handler subscribes per-user. Eliminates
    // the hard-refresh-after-admin-grant UX (member@customer.example triage).
    let event_bus = Arc::new(bunyip_domain::services::EventBus::new());
    info!("Event bus initialized");

    // Initialize OIDC provider (optional - only when OIDC_ISSUER is set)
    // SPEC-9.7.12: OIDC only when OIDC_ISSUER is set
    let oidc_provider: Option<Arc<OidcProvider>> = if config.oidc.enabled() {
        // the dev-kid guard is part of the startup audit in
        // `Config::from_env`, so a `dev-` kid in production never
        // reaches this point.
        let key_set = OidcKeySet::load(
            &config.oidc.jwt_private_key_path,
            &config.oidc.jwt_active_kid,
            &config.oidc.jwt_public_keys_dir,
        )
        .map_err(|e| {
            error!(error = %e, "Failed to load OIDC key set");
            anyhow::anyhow!("{}", e)
        })?;
        let provider = Arc::new(OidcProvider::new(
            config.oidc.clone(),
            Arc::new(key_set),
            pool.clone(),
        ));
        info!(
            issuer = %config.oidc.issuer.as_deref().unwrap_or("(none)"),
            active_kid = %config.oidc.jwt_active_kid,
            public_keys_dir = %config.oidc.jwt_public_keys_dir,
            "OIDC provider initialized",
        );
        Some(provider)
    } else {
        info!("OIDC provider disabled (OIDC_ISSUER not set)");
        None
    };

    // Register the OIDC provider as an `AtJwtVerifier` so the auth
    // extractors (`AuthenticatedUser`, `AdminUser`, `MemberUser`,
    // `OptionalUser`) accept OIDC at+jwt tokens in addition to legacy
    // HS256 access tokens. The extractor peeks at the JWT
    // header's `typ` claim and routes to whichever verifier matches;
    // when OIDC is disabled, `None` here means the extractor falls
    // back to HS256-only, preserving the earlier HS256-only behaviour.
    // SPEC-9.7.13: extractors accept at+jwt only when OIDC is on
    let at_jwt_verifier: Option<Arc<bunyip_domain::middleware::auth::BunyipAtJwtVerifier>> =
        oidc_provider
            .as_ref()
            .map(|p| Arc::clone(p) as Arc<bunyip_domain::middleware::auth::BunyipAtJwtVerifier>);

    // the same declared provider stack as the tier and email
    // configurations above.
    // SPEC-9.6.3: same provider stack as tier config
    let auto_ban_config = {
        use bunyip_api::repositories::AutoBanConfigRepository;
        let row = match AutoBanConfigRepository::get(&pool).await {
            Ok(row) => Some(row),
            Err(e) => {
                error!(error = %e, "auto_ban_config could not be read; resolving the auto-ban configuration from the file and environment providers alone");
                None
            }
        };
        let database = match row
            .as_ref()
            .map(AutoBanConfig::database_provider)
            .transpose()
        {
            Ok(provider) => provider.unwrap_or_default(),
            Err(failure) => fatal_config_error(failure.var, &failure.reason, &failure.remedy),
        };
        let stack = ConfigStack::with_database(database);
        stack.log_shadowed_providers();
        AutoBanConfig::resolve(&stack)
    };

    // the rate-limit rows are a configuration provider too, so a
    // cap set in compose that an admin row has made dead is reported at boot
    // exactly like a dead SMTP_HOST. The caps themselves are resolved per TTL
    // snapshot by RateLimitConfigRepository::effective, not here.
    // SPEC-9.6.4: boot report only; enforcement reports its own failures
    match bunyip_domain::repositories::RateLimitConfigRepository::list(&pool).await {
        Ok(rows) => ConfigStack::with_database(
            bunyip_domain::repositories::rate_limit_config::database_provider(&rows),
        )
        .log_shadowed_providers(),
        Err(e) => {
            error!(error = %e, "rate_limit_configs could not be read at boot, so an environment cap an admin row overrides is not reported; the enforcement path reports its own read failures")
        }
    }

    // Initialize account backup/restore service. One
    // adapter per entitled app. When Mokosh is configured (MOKOSH_BACKUP_API_URL
    // + the OIDC provider + the Mokosh OAuth client all present) the real HTTP
    // adapter calls Mokosh's tenant data export/import; otherwise the domain's
    // pending stub is used. New adapters register here without touching the
    // orchestration.
    // SPEC-9.7.14: real adapter only when fully configured
    let mokosh_adapter: Arc<dyn AppBackupAdapter> = {
        let url = std::env::var("MOKOSH_BACKUP_API_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        match (oidc_provider.as_ref(), url) {
            (Some(provider), Some(url)) => {
                // The mokosh-apps OAuth client (seeded in this same startup)
                // sources the minted token's audience + TTL.
                let mokosh_client_id =
                    uuid::Uuid::parse_str("b0000000-0000-4000-8000-000000000002")
                        .expect("static mokosh-apps client id");
                match provider.load_client(mokosh_client_id).await? {
                    Some(client) => {
                        info!("Mokosh backup adapter enabled");
                        // Split the timeout budget in two: a short
                        // connect bound so a mokosh-apps server that refuses
                        // or ignores the TCP handshake fails fast, and a long
                        // whole-request bound so a slow but legitimate export
                        // (SPEC-8.5.3 names a 30-second shape) still succeeds.
                        // The previous flat 5-second total timeout killed both
                        // in the same bucket, so a healthy export that just
                        // took longer than 5 seconds was reported as a hang.
                        let mokosh_http = reqwest::Client::builder()
                            .connect_timeout(std::time::Duration::from_secs(5))
                            .timeout(std::time::Duration::from_secs(60))
                            .build()
                            .expect("mokosh backup client builds with default roots");
                        Arc::new(MokoshHttpBackupAdapter::new(
                            mokosh_http,
                            url,
                            provider.clone(),
                            client,
                            pool.clone(),
                        )) as Arc<dyn AppBackupAdapter>
                    }
                    None => {
                        error!(
                            "MOKOSH_BACKUP_API_URL is set but the mokosh-apps OAuth client is \
                             missing; account backup falls back to the pending stub"
                        );
                        Arc::new(MokoshBackupAdapter)
                    }
                }
            }
            _ => Arc::new(MokoshBackupAdapter),
        }
    };
    let backup_service = BackupService::new(vec![mokosh_adapter]);

    // Initialize auto-ban service
    // SPEC-9.7.15: bans survive restart; load failure is logged
    let auto_ban_service = Arc::new(AutoBanService::new(auto_ban_config, pool.clone()));

    // Load existing bans from DB
    match auto_ban::load_active_bans(&pool).await {
        Ok(bans) => {
            auto_ban_service.load_bans(bans).await;
        }
        Err(e) => {
            error!(error = %e, "Failed to load IP bans from database");
        }
    }

    info!(
        enabled = auto_ban_config.enabled,
        threshold = auto_ban_config.threshold,
        "Auto-ban service initialized"
    );

    // Initialize the operator-facing update checker. Polls
    // BUNYIP_UPDATE_CHECK_URL (a Forgejo/Gitea releases/latest endpoint)
    // hourly with caching; disabled when the env var is unset.
    // SPEC-9.7.16: empty URL disables the checker
    let update_check_url = std::env::var("BUNYIP_UPDATE_CHECK_URL")
        .ok()
        .filter(|s| !s.is_empty());
    // secret_env supports the {NAME}_FILE compose-secret convention,
    // falling back to the plain env var.
    let update_check_token = secret_env("BUNYIP_UPDATE_CHECK_TOKEN");
    info!(
        enabled = update_check_url.is_some(),
        "Update checker initialized"
    );
    let update_checker = Arc::new(UpdateChecker::new(
        update_check_url,
        update_check_token,
        bunyip_api::version::current_version().to_string(),
        concat!("bunyip-api/", env!("CARGO_PKG_VERSION")),
    ));

    // SPEC-9.9.1: bind address is HOST_IP:APP_PORT
    let server_addr = config.server_addr();
    // CORS_ORIGIN is a comma-separated allow-list once multiple RPs register
    // (bunyip-web + mokosh-apps + drillmark). Parse it into a Vec so each
    // origin can be registered individually with the CorsLayer; passing the
    // raw comma-list as a single .allowed_origin() never matches any browser
    // Origin header.
    // SPEC-9.9.2: explicit allow-list only, no wildcard
    let cors_origins: Vec<String> = config
        .cors_origin
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    // The CSRF guard reuses the same allow-list: an origin trusted
    // to read responses is the same set trusted to originate a cookie write.
    // The guard itself lives in dunite-core; bunyip supplies its
    // app-specific exempt prefixes and ambient-cookie names. /oauth2/* and
    // /.well-known/* are cross-origin OIDC surfaces gated by PKCE + state +
    // nonce; /v1/webhooks/stripe is HMAC-authenticated by Stripe.
    // SPEC-9.9.4: cross-origin OIDC and HMAC webhook paths are exempt
    const CSRF_EXEMPT_PREFIXES: [&str; 3] = ["/oauth2/", "/.well-known/", "/v1/webhooks/stripe"];
    const CSRF_AMBIENT_COOKIES: [&str; 2] = ["access_token", "refresh_token"];
    let csrf_guard = dunite_core::middleware::OriginGuard::new(
        &cors_origins,
        &CSRF_EXEMPT_PREFIXES,
        &CSRF_AMBIENT_COOKIES,
    );

    let config_data = config.clone();

    // Spawn rate limit cleanup background task
    // SPEC-9.8.1, SPEC-9.8.2, SPEC-9.8.9: a failed tick is logged; loop continues
    let cleanup_pool = pool.clone();
    tokio::spawn(async move {
        info!("Rate limit cleanup task started");
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            match RateLimitRepository::cleanup_expired(&cleanup_pool).await {
                Ok(deleted) => {
                    if deleted > 0 {
                        info!(deleted, "Cleaned up expired rate limit entries");
                    }
                }
                Err(e) => {
                    error!(error = %e, "Failed to cleanup expired rate limit entries");
                }
            }
        }
    });

    // Sweep rate_limit_history on the same cadence. Retention is 24 hours:
    // past throttles answer the admin page's "has a rate limit fired
    // recently" question, older rows add nothing.
    // SPEC-9.8.3: 24 h retention
    let history_pool = pool.clone();
    tokio::spawn(async move {
        info!("Rate limit history retention task started");
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            match RateLimitHistoryRepository::sweep(&history_pool, 86400).await {
                Ok(deleted) => {
                    if deleted > 0 {
                        info!(deleted, "Swept expired rate_limit_history rows");
                    }
                }
                Err(e) => {
                    error!(error = %e, "Failed to sweep rate_limit_history");
                }
            }
        }
    });

    // Sweep rate_limit_traffic on the same cadence. The admin page's
    // maximum window is 1 day, so a 24h retention floor is enough.
    // SPEC-9.8.3: 24 h retention
    let traffic_pool = pool.clone();
    tokio::spawn(async move {
        info!("Rate limit traffic retention task started");
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            match RateLimitTrafficRepository::sweep(&traffic_pool, 86400).await {
                Ok(deleted) => {
                    if deleted > 0 {
                        info!(deleted, "Swept expired rate_limit_traffic rows");
                    }
                }
                Err(e) => {
                    error!(error = %e, "Failed to sweep rate_limit_traffic");
                }
            }
        }
    });

    // Spawn auto-ban cleanup background task (every 5 minutes)
    // SPEC-9.8.4: memory then database
    let ban_cleanup_pool = pool.clone();
    let ban_cleanup_service = auto_ban_service.clone();
    tokio::spawn(async move {
        info!("Auto-ban cleanup task started");
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        loop {
            interval.tick().await;
            // Clean in-memory state
            ban_cleanup_service.cleanup_expired().await;
            // Clean database
            match auto_ban::cleanup_expired_bans(&ban_cleanup_pool).await {
                Ok(deleted) => {
                    if deleted > 0 {
                        info!(deleted, "Cleaned up expired IP bans");
                    }
                }
                Err(e) => {
                    error!(error = %e, "Failed to cleanup expired IP bans");
                }
            }
        }
    });

    // Spawn feedback archive+purge background task (every 24h)
    // Archives closed feedback older than 90 days into feedback_archive, then hard-deletes it
    // SPEC-9.8.5: daily archive and purge
    let feedback_purge_pool = pool.clone();
    tokio::spawn(async move {
        info!("Feedback archive/purge task started");
        let mut interval = tokio::time::interval(Duration::from_secs(86400));
        loop {
            interval.tick().await;
            match FeedbackRepository::archive_and_purge_closed(&feedback_purge_pool).await {
                Ok(purged) => {
                    if purged > 0 {
                        info!(purged, "Archived and purged closed feedback records");
                    }
                }
                Err(e) => {
                    error!(error = %e, "Failed to archive/purge closed feedback");
                }
            }
        }
    });

    // grace-period sweep (hourly). The access predicates
    // (`AccessTokenClaims::has_member_access_static`, `User::is_access_allowed`)
    // already deny access once `grace_period_end` passes, so this sweep is not
    // what closes access; it is what keeps `membership_status` (the admin
    // membership list, the dashboard counts, `PLAN_MEMBER_STATUSES`) truthful
    // once the deadline is behind us, for a row a webhook event never revisits.
    // The guarded `UPDATE ... WHERE membership_status = 'grace_period' AND
    // grace_period_end < NOW()` in `end_expired_grace_periods` cannot overwrite
    // a concurrent payment-succeeded reactivation, which clears the window and
    // sets `active` before the sweep's predicate would match the row again.
    // SPEC-9.8.6: keeps membership_status truthful; not the access gate
    let grace_period_pool = pool.clone();
    tokio::spawn(async move {
        info!("Grace period sweep task started");
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        loop {
            interval.tick().await;
            match UserRepository::end_expired_grace_periods(&grace_period_pool).await {
                Ok(ended) => {
                    if !ended.is_empty() {
                        info!(count = ended.len(), "Ended expired grace periods");
                    }
                    for (user_id, email, role) in ended {
                        let audit_log = CreateAuditLog::new(AuditAction::GracePeriodEnded)
                            .with_actor(user_id, &email, &role)
                            .with_resource("user", user_id);
                        if let Err(e) =
                            AuditLogRepository::create(&grace_period_pool, audit_log).await
                        {
                            error!(error = %e, user_id = %user_id, "Failed to create audit log for grace period ended");
                        }
                    }
                }
                Err(e) => {
                    error!(error = %e, "Failed to end expired grace periods");
                }
            }
        }
    });

    // e2e disposable-account reaper (non-production safety net).
    // Catches disposable test accounts a crashed e2e run created but never
    // self-deleted (its per-test `DELETE /v1/users/me?purge` never ran). Spawned
    // ONLY when hard-purge is permitted (non-production environment +
    // BUNYIP_E2E_BOOTSTRAP_ALLOW=true), so it can never touch a real user on
    // production. Hard-deletes rows whose email carries the disposable
    // subaddress marker `+e2e-` and that are older than the age threshold.
    // SPEC-9.8.7: never spawned in production
    if config.e2e_purge_enabled() {
        // Hourly sweep; only disposables older than 6h are eligible, so the
        // reaper can never race a live test mid-run. The `+e2e-` marker is the
        // plus-subaddress every disposable email carries (e2e/lib/accounts.ts).
        const E2E_REAPER_INTERVAL_SECS: u64 = 3600;
        const E2E_REAPER_MAX_AGE_SECS: i64 = 6 * 3600;
        const E2E_DISPOSABLE_EMAIL_PATTERN: &str = "%+e2e-%";
        let reaper_pool = pool.clone();
        let reaper_mirzam = mirzam_sync.clone();
        tokio::spawn(async move {
            info!("E2E disposable-account reaper started (non-production)");
            let mut interval = tokio::time::interval(Duration::from_secs(E2E_REAPER_INTERVAL_SECS));
            loop {
                interval.tick().await;
                match UserRepository::hard_delete_stale_disposable(
                    &reaper_pool,
                    E2E_DISPOSABLE_EMAIL_PATTERN,
                    E2E_REAPER_MAX_AGE_SECS,
                )
                .await
                {
                    Ok(reaped) => {
                        if !reaped.is_empty() {
                            info!(
                                reaped = reaped.len(),
                                "Reaped stale e2e disposable accounts"
                            );
                        }
                        // a reaped account leaves Mirzam's lists
                        // like any deleted one. A row already soft-deleted
                        // left them when it was deleted.
                        for (user_id, email, was_verified, soft_deleted) in reaped {
                            // SPEC-9.8.8: soft-deleted accounts already left the lists
                            if !soft_deleted {
                                reaper_mirzam.notify(
                                    bunyip_domain::services::mirzam_sync::AccountChange::Deleted {
                                        user_id,
                                        email,
                                        was_verified,
                                    },
                                );
                            }
                        }
                    }
                    Err(e) => {
                        error!(error = %e, "Failed to reap stale e2e disposable accounts");
                    }
                }
            }
        });
    }

    info!(address = %server_addr, "Starting HTTP server");

    // Pre-clone OCI handles for the OCI server (primary closure moves the originals)
    let manifest_cache_oci = manifest_cache.clone();
    let blob_cache_oci = blob_cache.clone();
    let oci_limiter_oci = oci_limiter.clone();
    let oci_token_service_oci = oci_token_service.clone();
    let forgejo_registry_client_oci = forgejo_registry_client.clone();
    let oci_pull_counter_oci = oci_pull_counter.clone();
    let pool_oci_server = pool.clone();
    let cfg_oci_server = config_data.oci.clone();

    // Process start instant, surfaced as SystemHealth.uptime_seconds. `Instant`
    // is `Copy`, so the per-worker `move` factory closure just copies it.
    let server_start = std::time::Instant::now();

    // Single shared reqwest client for OIDC backchannel-logout delivery
    // Built once at startup so a builder error fails fast instead
    // of being silently swallowed per request; cloned per worker (reqwest
    // clones share one connection pool).
    // SPEC-9.7.17: built once so a builder error fails at boot
    let backchannel_http_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| anyhow::anyhow!("failed to build backchannel logout HTTP client: {e}"))?;

    // SPEC-2.2.4 / SPEC-2.2.5: the primary server always starts; its
    // middleware order below is the one SPEC-2.2.5 fixes.
    // SPEC-9.9.6, SPEC-9.9.7, SPEC-9.9.8: wrap order is innermost-first; app data is per worker
    let primary = HttpServer::new(move || {
        // Configure CORS. Only the explicit CORS_ORIGIN entries are echoed
        // back with credentials; everything else gets no
        // Access-Control-Allow-Origin. Per the CORS policy (docs/cors.md /
        // "No wildcards. Always use an explicit, comma-separated
        // list"), we deliberately do NOT register an `allowed_origin_fn`:
        // actix evaluates that closure in addition to the explicit list, and a
        // prefix/suffix match there (`starts_with("http://localhost")` or a
        // bare `ends_with(".{apex}")`) reflects credentialed CORS to
        // attacker-controlled hosts (`http://localhost.attacker.com`, any
        // `*.{apex}` subdomain). For local dev, enumerate the dev origin (e.g.
        // `http://localhost:4400`) in CORS_ORIGIN instead.
        // SPEC-9.9.2, SPEC-9.9.3: no allowed_origin_fn
        let mut cors = Cors::default();
        for o in &cors_origins {
            cors = cors.allowed_origin(o);
        }
        let cors = cors
            .allowed_methods(vec!["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
            .allowed_headers(vec![
                actix_web::http::header::AUTHORIZATION,
                actix_web::http::header::ACCEPT,
                actix_web::http::header::CONTENT_TYPE,
                actix_web::http::header::COOKIE,
            ])
            .expose_headers(vec![actix_web::http::header::SET_COOKIE])
            .supports_credentials()
            .max_age(3600);

        // The OIDC authorize flow legitimately reaches the registered RP app
        // origins (an OAuth client `redirect_uri` origin; a public API origin
        // distinct from the serving origin). Those are exactly the configured
        // CORS_ORIGIN entries, so widen only `connect-src` / `form-action` of
        // the dunite CSP to allowlist them instead of relaxing the whole
        // policy or hardcoding a brand origin in the generic crate.
        // SPEC-9.9.5: only RP origins widen connect-src and form-action
        let csp = CspConfig {
            connect_src: cors_origins.clone(),
            form_action: cors_origins.clone(),
        };

        App::new()
            // gzip /v1 responses. Measured on the three largest
            // real payloads, the admin lists compress ~10:1 (users?per_page=100:
            // 56,974 -> 5,391 bytes; audit-logs: 31,974 -> 4,919), far past the
            // 10 KB threshold the issue set. Innermost of the middleware stack
            // so it sees the final body. The two streamed responses on this
            // stack opt out via `compress::mark_uncompressed`; see that module.
            .wrap(actix_web::middleware::Compress::default())
            // Add middleware (order matters - executed in reverse order)
            // Root span records the trusted external client IP in
            // `http.client_ip`, not the spoofable actix realip.
            .wrap(TracingLogger::<
                bunyip_api::root_span::ClientIpRootSpanBuilder,
            >::new())
            // Log the external client IP (trusted XFF behind Traefik), not the
            // proxy's socket peer, so request lines are attributable.
            .wrap(bunyip_api::access_log::access_logger())
            .wrap(SecurityHeaders::with_csp(csp))
            .wrap(RequestIdMiddleware)
            // CSRF guard for cookie-authenticated writes. Wrapped
            // before `cors` so it runs INSIDE it: CORS answers the preflight,
            // this rejects a state-changing cookie request whose Origin /
            // Referer is not a CORS_ORIGIN entry.
            .wrap(csrf_guard.clone())
            .wrap(cors)
            // default per-IP / per-user cap under every route, so
            // an endpoint added without its own `check_rate_limit` is still
            // throttled. Inside AutoBanMiddleware, so a banned IP is rejected
            // before it costs a rate-limit row.
            .wrap(bunyip_api::rate_limit_floor::RateLimitFloor::new(
                pool.clone(),
            ))
            // Auto-ban runs outermost - rejects banned IPs before CORS processing
            .wrap(AutoBanMiddleware::new(auto_ban_service.clone()))
            // Generic extractor errors: malformed body / path /
            // query / form parameters return the AppError envelope with a
            // generic message instead of actix's raw parse text. JSON keeps its
            // 32 KB limit.
            .app_data(bunyip_api::extractors::json_config())
            .app_data(bunyip_api::extractors::path_config())
            .app_data(bunyip_api::extractors::query_config())
            .app_data(bunyip_api::extractors::form_config())
            // Add database pool to app state
            .app_data(web::Data::new(pool.clone()))
            // Self-service NOBYPASSRLS pool for per-user RLS reads.
            .app_data(web::Data::new(app_pool.clone()))
            // Share the auto-ban service with the admin IP-ban handlers so they
            // can list/lift bans against the same in-memory map the middleware
            // enforces. `Data::from` reuses the existing Arc
            // instead of double-wrapping it.
            .app_data(web::Data::from(auto_ban_service.clone()))
            // Server start instant for uptime reporting
            .app_data(web::Data::new(server_start))
            // In-memory error-log buffer for the admin log view.
            .app_data(web::Data::new(error_log.clone()))
            // Add services to app state
            .app_data(jwt_service.clone())
            // Register the at+jwt verifier as an
            // `Arc<BunyipAtJwtVerifier>` so the auth extractors can
            // accept OIDC at+jwt tokens. Cloned per worker; the
            // underlying `OidcProvider` is shared (it owns `Arc`s
            // internally). When OIDC is disabled (`oidc_provider ==
            // None`), this call is a no-op and the extractor falls
            // back to legacy HS256-only verification.
            .app_data(at_jwt_verifier.clone().unwrap_or_else(|| {
                Arc::new(bunyip_domain::middleware::auth::DisabledAtJwtVerifier::new())
                    as Arc<bunyip_domain::middleware::auth::BunyipAtJwtVerifier>
            }))
            .app_data(web::Data::new(auth_service.clone()))
            .app_data(web::Data::new(mirzam_sync.clone()))
            .app_data(web::Data::new(email_service.clone()))
            .app_data(web::Data::new(mailer_relay.clone()))
            .app_data(web::Data::new(suppression.clone()))
            .app_data(web::Data::new(
                bunyip_api::handlers::mailer::MailerWebhookSecret(mailer_webhook_secret.clone()),
            ))
            .app_data(web::Data::new(stripe_service.clone()))
            .app_data(web::Data::new(totp_service.clone()))
            .app_data(web::Data::new(webhook_service.clone()))
            .app_data(web::Data::new(backup_service.clone()))
            .app_data(web::Data::new(event_bus.clone()))
            .app_data(web::Data::new(app_key_set.clone()))
            .app_data(web::Data::new(config_data.clone()))
            .app_data(web::Data::new(download_limiter.clone()))
            .app_data(web::Data::new(download_counter.clone()))
            .app_data(web::Data::new(release_cache.clone()))
            .app_data(web::Data::new(download_cache.clone()))
            .app_data(web::Data::new(manifest_cache.clone()))
            .app_data(web::Data::new(blob_cache.clone()))
            .app_data(web::Data::new(oci_limiter.clone()))
            .app_data(web::Data::new(oci_token_service.clone()))
            .app_data(web::Data::new(config_data.oci.clone()))
            .app_data(web::Data::new(forgejo_registry_client.clone()))
            // OIDC provider (None when OIDC_ISSUER is not set; handlers return 404)
            .app_data(web::Data::new(oidc_provider.clone()))
            .app_data(web::Data::new(backchannel_http_client.clone()))
            .app_data(web::Data::new(tier_config.clone()))
            .app_data(web::Data::new(pricing_cache.clone()))
            .app_data(web::Data::new(branding_cache.clone()))
            .app_data(web::Data::new(feature_toggles.clone()))
            // Update checker for the root-level /version endpoint
            .app_data(web::Data::new(update_checker.clone()))
            .app_data(web::Data::new(ip_enrich.clone()))
            // shared MX-record resolver for the feedback spam gate.
            // `Data::from(Arc<T>)` yields `Data<T>` (here
            // `Data<dyn MxResolver>`), not `Data<Arc<T>>`; the handler extracts
            // `Data<Arc<dyn MxResolver>>`, a different type, so this lookup has
            // always missed and every /v1/feedback submission 500ed. `Data::new`
            // wraps the `Arc<dyn MxResolver>` value itself, matching the handler.
            .app_data(web::Data::new(Arc::clone(&mx_resolver)))
            // Configure routes
            .configure(routes::configure)
    })
    // SPEC-2.4.2: primary listener bind
    .bind(&server_addr)?
    .shutdown_timeout(30)
    .run();

    // SPEC-9.10.1, SPEC-9.10.2: enabled without Forgejo is a warning, not a failure
    let oci_ready = config.oci.enabled && forgejo_registry_client_oci.is_some();
    if config.oci.enabled && forgejo_registry_client_oci.is_none() {
        tracing::warn!(
            "OCI_REGISTRY_ENABLED=true but FORGEJO_BASE_URL / FORGEJO_API_TOKEN are unset - \
             OCI registry server will NOT be started"
        );
    }

    // SPEC-9.9.9: printed once the primary listener is bound
    // Startup banner (the primary listener is already bound at this point).
    println!();
    println!("  ===================================================");
    println!("   bunyip-api  (PSA Systems)");
    println!("   API listening on  http://{server_addr}");
    if let Some(issuer) = config.oidc.issuer.as_deref() {
        println!("   OIDC issuer       {issuer}");
    }
    if oci_ready {
        println!(
            "   OCI registry on   http://{}:{}",
            config.host, config.oci.port
        );
    }
    println!("  ===================================================");
    println!();

    if oci_ready {
        let oci_addr = format!("{}:{}", config.host, config.oci.port);
        let mc = manifest_cache_oci;
        let bc = blob_cache_oci;
        let ol = oci_limiter_oci;
        let ots = oci_token_service_oci;
        let cfg_oci = cfg_oci_server;
        let frc = forgejo_registry_client_oci;
        let counter = oci_pull_counter_oci;
        let pool_oci = pool_oci_server;

        info!(address = %oci_addr, "Starting OCI registry server");

        // SPEC-2.2.4: the OCI server starts only when OCI is enabled and a
        // Forgejo registry client is configured; it is awaited alongside the
        // primary server below.
        // SPEC-9.10.4, SPEC-9.10.5: no CORS, CSRF, floor, ban or compression here
        let oci = HttpServer::new(move || {
            App::new()
                // Same external-client-IP attribution in the root span as the
                // primary app.
                .wrap(TracingLogger::<
                    bunyip_api::root_span::ClientIpRootSpanBuilder,
                >::new())
                // Same external-client-IP attribution as the primary app
                //. The OCI server registers no `Config`, so no
                // proxy is trusted and this logs the socket peer, matching the
                // prior `%a` behaviour until trusted proxies are wired here.
                .wrap(bunyip_api::access_log::access_logger())
                // OCI registry serves no OIDC flow; the locked-down default CSP
                // (no extra allowlist origins) is correct here.
                .wrap(SecurityHeaders::new())
                .wrap(RequestIdMiddleware)
                // generic WWW-Authenticate middleware, driven
                // directly off OciConfig's two interpolated strings.
                .wrap(WwwAuthenticate::new(
                    cfg_oci.realm_url(),
                    cfg_oci.service.clone(),
                ))
                .app_data(web::Data::new(pool_oci.clone()))
                // Raw Arc for the OciBearerUser extractor
                .app_data(ots.clone())
                // web::Data for the issue_token handler
                .app_data(web::Data::new(ots.clone()))
                .app_data(web::Data::new(mc.clone()))
                .app_data(web::Data::new(bc.clone()))
                .app_data(web::Data::new(ol.clone()))
                .app_data(web::Data::new(counter.clone()))
                .app_data(web::Data::new(cfg_oci.clone()))
                .app_data(web::Data::new(frc.clone()))
                .configure(bunyip_oci::routes::configure)
        })
        // SPEC-2.4.2: OCI listener bind
        .bind(&oci_addr)?
        .shutdown_timeout(30)
        .run();

        // SPEC-9.10.6: either server exiting ends the process
        tokio::try_join!(primary, oci)?;
    } else {
        // SPEC-9.10.3: primary server only
        info!("OCI registry server disabled (requires OCI_REGISTRY_ENABLED=true + FORGEJO_BASE_URL + FORGEJO_API_TOKEN)");
        primary.await?;
    }

    Ok(())
}

// SPEC-9.11.1: closed set of subcommand names
/// Maintenance subcommands. Anything but a known
/// subcommand is an error rather than a silently-ignored argument.
async fn run_subcommand(
    subcommand: &str,
    args: &[String],
    pool: &sqlx::PgPool,
    config: &Config,
) -> anyhow::Result<()> {
    use bunyip_api::config::SecretsProvider;
    use bunyip_api::secrets;

    // the `secrets-*` family is the non-destructive pre-flight the
    // operator runs on a HEALTHY deployment, before a cutover, instead of
    // discovering a mistake as a crash loop after the old configuration stopped
    // serving. Infisical is inspected when the deployment has it enabled, which
    // is what makes "is `--to infisical` ready?" answerable.
    let key_set = config.app_key_set();
    // SPEC-9.11.2: pre-flight inspects Infisical when enabled
    let probe = if config.infisical.enabled || config.secrets_provider == SecretsProvider::Infisical
    {
        secrets::InfisicalProbe::Inspect
    } else {
        secrets::InfisicalProbe::Skip
    };

    match subcommand {
        // SPEC-9.11.3
        "secrets-status" => {
            reject_unknown_flags("secrets-status", args, &[], &["--json"])?;
            let survey = secrets::survey(pool, config, &key_set, probe).await?;
            let report = secrets::status_report(&survey);
            if args.iter().any(|arg| arg == "--json") {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", secrets::render_status(&report));
            }
            Ok(())
        }
        // SPEC-9.11.4
        "secrets-migrate" => {
            reject_unknown_flags(
                "secrets-migrate",
                args,
                &["--to"],
                &["--dry-run", "--allow-missing"],
            )?;
            let target = match args.iter().position(|arg| arg == "--to") {
                Some(idx) => args
                    .get(idx + 1)
                    .and_then(|raw| SecretsProvider::parse(raw)),
                None => None,
            };
            let Some(target) = target else {
                anyhow::bail!(
                    "secrets-migrate needs --to <{}>",
                    SecretsProvider::LEGAL_VALUES
                );
            };
            // Infisical as the target must be read BEFORE we plan (and again
            // after we write), even when INFISICAL_ENABLED=false in the
            // current deployment: the migration is how the operator turns
            // Infisical on, so we have to answer "can I read it?" before any
            // write, not after. A read-failure then fails the run cleanly
            // before any secret is copied.
            let probe = if target == SecretsProvider::Infisical {
                secrets::InfisicalProbe::Inspect
            } else {
                probe
            };
            let survey = secrets::survey(pool, config, &key_set, probe).await?;
            let dry_run = args.iter().any(|arg| arg == "--dry-run");
            // A governed secret with no value in any provider fails the run rather
            // than migrating to a blank; --allow-missing skips it
            // explicitly for a deployment that does not use that feature.
            let allow_missing = args.iter().any(|arg| arg == "--allow-missing");
            let summary = secrets::run_migration(
                pool,
                config,
                &key_set,
                &survey,
                target,
                dry_run,
                allow_missing,
                probe,
            )
            .await?;
            print!("{summary}");
            Ok(())
        }
        // SPEC-9.11.6
        "config-status" => {
            reject_unknown_flags("config-status", args, &[], &["--json"])?;
            // the configuration twin of `secrets-status`. Reads the
            // three admin-managed rows and reports, per key, which provider is
            // serving it and which providers hold a value that is ignored.
            let stack = bunyip_api::config_status::survey(pool).await?;
            let report = bunyip_domain::config_providers::status_report(&stack);
            if args.iter().any(|arg| arg == "--json") {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!(
                    "{}",
                    bunyip_domain::config_providers::render_status(&report)
                );
            }
            Ok(())
        }
        // SPEC-9.11.8: plaintext secret is printed here only
        "machine-client" => {
            // register / rotate / disable / list the `oauth_clients`
            // credential a calling app presents to the mailer relay. The module
            // returns the report rather than printing it, so the plaintext
            // secret is written to stdout here and nowhere else.
            let report =
                bunyip_api::machine_client::run(pool, &config.email.base_url, args).await?;
            print!("{report}");
            Ok(())
        }
        // SPEC-9.11.5
        "secrets-purge" => {
            reject_unknown_flags("secrets-purge", args, &[], &["--confirm"])?;
            let survey = secrets::survey(pool, config, &key_set, probe).await?;
            let confirm = args.iter().any(|arg| arg == "--confirm");
            let summary = secrets::run_purge(pool, config, &survey, confirm).await?;
            print!("{summary}");
            Ok(())
        }
        // SPEC-9.11.9: read-only unless --apply
        "reconcile-duplicate-prices" => {
            reject_unknown_flags("reconcile-duplicate-prices", args, &[], &["--apply"])?;
            // clean up duplicate active prices left by a partially
            // failed replace. Read-only unless `--apply`. A CLI, not a
            // background job or a button, so an operator stays in the loop for an
            // archive (the silent withdrawal the archive guard exists to prevent).
            let survey = secrets::survey(pool, config, &key_set, probe).await?;
            let stripe = build_stripe_service(pool, &survey).await;
            let apply = args.iter().any(|arg| arg == "--apply");
            let report = bunyip_api::reconcile_prices::reconcile(pool, &stripe, apply).await?;
            print!("{report}");
            Ok(())
        }
        // the settings archive. Both halves take the passphrase from
        // a FILE (or stdin), never from a flag: an argument is visible in `ps`
        // and in `docker inspect`, and this one unlocks every integration secret
        // at once.
        // SPEC-9.11.10: passphrase from a file, never a flag
        "settings-export" => {
            reject_unknown_flags(
                "settings-export",
                args,
                &["--passphrase-file", "--output"],
                &["--include-catalog", "--include-oauth-clients"],
            )?;
            let passphrase = bunyip_api::settings_archive::read_passphrase(
                &flag_value(args, "--passphrase-file").ok_or_else(|| {
                    anyhow::anyhow!(
                        "settings-export needs --passphrase-file <path|-> (a flag that took \
                             the passphrase itself would put it in the process list)"
                    )
                })?,
            )?;
            let output = flag_value(args, "--output").ok_or_else(|| {
                anyhow::anyhow!(
                    "settings-export needs --output <path> (an existing path is refused)"
                )
            })?;
            let options = bunyip_api::settings_archive::ExportOptions {
                include_catalog: args.iter().any(|arg| arg == "--include-catalog"),
                include_oauth_clients: args.iter().any(|arg| arg == "--include-oauth-clients"),
            };

            let snapshot =
                bunyip_api::settings_archive::export(pool, config, &key_set, options).await?;
            let inputs = bunyip_api::settings_archive::passphrase_inputs(&snapshot, config);
            let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
            let bytes = bunyip_api::settings_archive::seal(&snapshot, &passphrase, &inputs).await?;
            bunyip_api::settings_archive::write_archive(&output, &bytes)?;
            println!(
                "settings-export: wrote {output} (mode 0600). Keep it and its passphrase apart, \
                 and note that it holds every integration secret in plaintext once opened."
            );
            // A refusal point is not a reason to withhold the archive: the
            // operator still needs it to see what to fix. Report every point
            // so a one-pass fix is possible, then exit success (the archive
            // is on disk).
            let refusal_points =
                bunyip_api::settings_archive::validate_snapshot_collect(config, &snapshot);
            if !refusal_points.is_empty() {
                print!(
                    "{}",
                    bunyip_api::settings_archive::render_refusal_points(&refusal_points)
                );
            }
            Ok(())
        }
        // SPEC-9.11.11: partial import prints then fails
        "settings-import" => {
            reject_unknown_flags(
                "settings-import",
                args,
                &["--passphrase-file", "--input"],
                &["--dry-run"],
            )?;
            let passphrase = bunyip_api::settings_archive::read_passphrase(
                &flag_value(args, "--passphrase-file").ok_or_else(|| {
                    anyhow::anyhow!("settings-import needs --passphrase-file <path|->")
                })?,
            )?;
            let input = flag_value(args, "--input")
                .ok_or_else(|| anyhow::anyhow!("settings-import needs --input <path>"))?;
            let dry_run = args.iter().any(|arg| arg == "--dry-run");

            let bytes = bunyip_api::settings_archive::read_archive(&input)?;
            let snapshot = bunyip_api::settings_archive::open(&bytes, &passphrase).await?;

            if dry_run {
                let plan =
                    bunyip_api::settings_archive::plan(pool, config, &key_set, &snapshot).await?;
                print!("{}", bunyip_api::settings_archive::render_plan(&plan));
                return Ok(());
            }

            let report =
                bunyip_api::settings_archive::apply(pool, config, &key_set, &snapshot, None)
                    .await?;
            print!("{}", bunyip_api::settings_archive::render_report(&report));
            // A partial import is reported in full and THEN fails: the operator
            // needs the per-step verdict more than they need a bare exit code.
            let unapplied = report.unapplied();
            if !unapplied.is_empty() {
                anyhow::bail!(
                    "settings-import did not complete: {} step(s) did not apply ({}). Every step \
                     is a replace, so fix the cause and re-run the same import.",
                    unapplied.len(),
                    unapplied
                        .iter()
                        .map(|s| s.step.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            Ok(())
        }
        // SPEC-9.11.12: counts print first, then failure fails the run
        "mirzam-backfill" => {
            reject_unknown_flags("mirzam-backfill", args, &[], &[])?;
            // put the accounts that predate the Mirzam integration
            // on its two lists. Safe to re-run: an address already on a list,
            // or one that left product updates, is left as it is. The counts
            // print first, then any failure fails the run.
            let report = bunyip_api::mirzam_sync::backfill(
                pool,
                config,
                &key_set,
                &bunyip_domain::services::mirzam_sync::MIRZAM_RETRY_DELAYS,
                bunyip_domain::services::mirzam_backfill::MIRZAM_BACKFILL_PACE,
            )
            .await?;
            info!(
                added = report.added,
                already_on = report.already_on,
                left_alone = report.left_alone,
                failed = report.failed,
                "mirzam-backfill finished"
            );
            print!("{report}");
            if report.failed > 0 {
                anyhow::bail!(
                    "mirzam-backfill: {} account(s) failed; fix the cause and re-run, which leaves \
                     the accounts already done as they are",
                    report.failed
                );
            }
            Ok(())
        }
        // The break-glass option: break-glass password reset. Mints a one-time
        // password-reset token OUT OF BAND of SMTP, prints the URL to stdout,
        // and audits the action. The SMTP-outage escape hatch when
        // SMTP_FALLBACK_* is unavailable (or also down); shared with the user
        // by phone / Signal / out-of-band channel.
        "break-glass-password-reset" => run_break_glass_password_reset(args, pool, config).await,
        other => run_reencrypt_subcommand(other, pool, config).await,
    }
}

/// The break-glass option: the break-glass password-reset subcommand body.
///
/// Takes `--email <user>` and `--i-understand`. The latter is the "yes, I
/// mean it" opt-in: the subcommand prints a bearer-shaped URL to stdout,
/// which bypasses SMTP entirely. The minting + auditing logic lives in
/// `bunyip_api::break_glass` so an integration test can drive it against a
/// real database; this function is the CLI veneer (argument parsing,
/// stdout/stderr split, the --i-understand gate).
async fn run_break_glass_password_reset(
    args: &[String],
    pool: &sqlx::PgPool,
    config: &Config,
) -> anyhow::Result<()> {
    reject_unknown_flags(
        "break-glass-password-reset",
        args,
        &["--email"],
        &["--i-understand"],
    )?;
    let email = flag_value(args, "--email").ok_or_else(|| {
        anyhow::anyhow!(
            "break-glass-password-reset needs --email <user>; the user whose password reset \
             URL to print to stdout. Pair with --i-understand."
        )
    })?;
    if !args.iter().any(|a| a == "--i-understand") {
        anyhow::bail!(
            "break-glass-password-reset refused: pass --i-understand to confirm you want a \
             one-time password-reset URL printed to stdout. This URL is a bearer credential; \
             do not log it, do not paste it into a shared channel, and share it only on an \
             out-of-band path (phone / signed DM / in-person) with the account holder. \
             Audited as `break_glass_password_reset` with actor `break-glass-cli`."
        );
    }

    let jwt_secret = secret_env("JWT_SECRET").ok_or_else(|| {
        anyhow::anyhow!(
            "JWT_SECRET (or JWT_SECRET_FILE) must be set for break-glass-password-reset; \
             the subcommand uses the same HMAC pepper the running server does to hash the \
             minted token for storage."
        )
    })?;
    let outcome =
        bunyip_api::break_glass::mint_break_glass_reset(pool, config, &email, &jwt_secret).await?;

    // The one piece of output the operator is here for. Keep it on its own
    // line so a `--quiet` wrapper can pipe it directly; the surrounding lines
    // go to stderr so they do not contaminate a captured stdout.
    eprintln!(
        "break-glass-password-reset: minted a one-time URL for {} (expires {}).",
        outcome.target_email, outcome.expires_at
    );
    eprintln!("Share it OUT OF BAND with the account holder; it is a bearer credential.");
    println!("{}", outcome.url);
    Ok(())
}

// SPEC-9.11.14
/// The value following `flag` in `args`, for the hand-rolled subcommand parsing
/// this binary uses instead of a CLI framework.
fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let idx = args.iter().position(|arg| arg == flag)?;
    args.get(idx + 1).cloned()
}

/// Reject any argument the caller did not declare for this subcommand. A
/// mistyped flag used to be silently ignored, which turned a `--dryrun` into a
/// write.
fn reject_unknown_flags(
    subcommand: &str,
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
) -> anyhow::Result<()> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if value_flags.contains(&arg.as_str()) {
            i += 2;
            continue;
        }
        if bool_flags.contains(&arg.as_str()) {
            i += 1;
            continue;
        }
        anyhow::bail!("{subcommand}: unexpected argument {arg:?}");
    }
    Ok(())
}

#[cfg(test)]
mod reject_unknown_flags_tests {
    use super::reject_unknown_flags;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn accepts_declared_value_and_bool_flags() {
        let args = argv(&["--to", "infisical", "--dry-run", "--allow-missing"]);
        reject_unknown_flags(
            "secrets-migrate",
            &args,
            &["--to"],
            &["--dry-run", "--allow-missing"],
        )
        .expect("declared flags accepted");
    }

    #[test]
    fn rejects_mistyped_bool_flag() {
        let args = argv(&["--to", "infisical", "--dryrun"]);
        let err = reject_unknown_flags(
            "secrets-migrate",
            &args,
            &["--to"],
            &["--dry-run", "--allow-missing"],
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("--dryrun"),
            "error names the offending arg: {err}"
        );
    }

    #[test]
    fn rejects_stray_positional() {
        let args = argv(&["--to", "infisical", "extra"]);
        let err =
            reject_unknown_flags("secrets-migrate", &args, &["--to"], &["--dry-run"]).unwrap_err();
        assert!(err.to_string().contains("extra"));
    }

    #[test]
    fn value_flag_consumes_a_dash_value() {
        let args = argv(&["--passphrase-file", "-", "--output", "/tmp/x"]);
        reject_unknown_flags(
            "settings-export",
            &args,
            &["--passphrase-file", "--output"],
            &[],
        )
        .expect("`-` is a valid passphrase-file value");
    }

    #[test]
    fn empty_args_pass() {
        reject_unknown_flags("secrets-status", &[], &[], &["--json"]).expect("no args is legal");
    }
}

// SPEC-9.11.9: mirrors the startup construction
/// build a `StripeService` for a CLI subcommand the same way startup
/// does - non-secret settings from the `stripe_config` row, the secret key and
/// webhook secret from the declared secrets provider (the survey). An unreadable row
/// or a missing secret key yields the disabled service, so the caller can report
/// "nothing to do" rather than crash.
async fn build_stripe_service(
    pool: &sqlx::PgPool,
    survey: &bunyip_api::secrets::Survey,
) -> std::sync::Arc<StripeService> {
    use bunyip_api::config::GovernedSecret;
    use bunyip_api::repositories::StripeConfigRepository;

    let row = match StripeConfigRepository::get(pool).await {
        Ok(row) => Some(row),
        Err(e) => {
            error!(error = %e, "reconcile: failed to read stripe_config; treating Stripe as disabled");
            None
        }
    };
    let cfg = match (&row, survey.value(GovernedSecret::StripeSecretKey)) {
        (Some(row), Some(secret_key)) => {
            let mut cfg = stripe_settings_from_db_model(row);
            cfg.secret_key = secret_key.to_string();
            cfg.webhook_secret = survey
                .value(GovernedSecret::StripeWebhookSecret)
                .map(str::to_string)
                .unwrap_or(unconfigured_stripe_config().webhook_secret);
            cfg
        }
        _ => unconfigured_stripe_config(),
    };
    std::sync::Arc::new(StripeService::new(cfg))
}

/// The re-encryption pass, split out so the subcommand table above
/// reads as one match.
async fn run_reencrypt_subcommand(
    subcommand: &str,
    pool: &sqlx::PgPool,
    config: &Config,
) -> anyhow::Result<()> {
    match subcommand {
        // SPEC-9.11.13: undecryptable values fail the run
        "reencrypt-secrets" => {
            let summary = bunyip_api::reencrypt::reencrypt_all(pool, &config.app_key_set()).await?;
            info!(%summary, "reencrypt-secrets finished");
            println!("reencrypt-secrets: {summary}");
            for item in &summary.undecryptable {
                println!("  undecryptable, left untouched: {item}");
            }
            if !summary.undecryptable.is_empty() {
                anyhow::bail!(
                    "{} value(s) decrypt with neither APP_ENCRYPTION_KEY nor any \
                     APP_ENCRYPTION_KEY_PREV entry; add the missing key and re-run",
                    summary.undecryptable.len()
                );
            }
            Ok(())
        }
        // SPEC-2.2.2: an unrecognized subcommand is an error naming every
        // known one, not a silently-ignored argument or a server start.
        other => anyhow::bail!(
            "unknown subcommand {other:?} (known: reencrypt-secrets, secrets-status, \
             secrets-migrate, secrets-purge, config-status, machine-client, \
             reconcile-duplicate-prices, settings-export, settings-import, mirzam-backfill, \
             break-glass-password-reset)"
        ),
    }
}

// SPEC-9.5.5, SPEC-9.5.6, SPEC-9.5.7
/// Env-driven, idempotent upsert of a browser SPA OIDC client.
///
/// Reads the per-client env vars (via `secret_env`, so the `{NAME}_FILE`
/// compose-secret convention works and empty counts as unset). Registration is
/// gated on the two vars login actually requires: `*_REDIRECT_URIS` and
/// `*_AUDIENCE`. When both are present it upserts the row keyed on the fixed
/// `client_id` UUID, writing only `redirect_uris`, `post_logout_redirect_uris`,
/// and `audience`; every other column (`client_type`, `name`, scopes, grant
/// types, auth method, `require_pkce`, TTL) keeps its migration-defined value
/// via `DO UPDATE` of only those three columns. `*_POST_LOGOUT_REDIRECT_URIS`
/// is optional (the column is `TEXT[] DEFAULT '{}'`); when unset it upserts an
/// empty array rather than skipping the whole client, so a partial config can
/// never silently leave the stale staging row in place. The `*_REDIRECT_URIS` /
/// `*_POST_LOGOUT_REDIRECT_URIS` vars are comma-separated. When either required
/// var is unset the client is skipped with a log line (env-gated, like
/// SETUP_DEFAULT_ADMIN) so an undeployed client never resurfaces a stale row.
async fn upsert_spa_oidc_client(
    pool: &sqlx::PgPool,
    client_id: &str,
    name: &str,
    redirect_uris_var: &str,
    post_logout_var: &str,
    audience_var: &str,
    backchannel_logout_var: &str,
    seed_redirect_uris: &[&str],
    seed_post_logout: &[&str],
    seed_audience: &str,
    seed_backchannel_logout: Option<&str>,
) -> anyhow::Result<()> {
    let (Some(redirect_uris), Some(audience)) =
        (secret_env(redirect_uris_var), secret_env(audience_var))
    else {
        // no env override for this client in this environment. The
        // migration seed is a8n-specific, so for a self-hoster it points at
        // hosts they do not control. Delete the row ONLY if it still matches
        // the known migration seed on every URL-ish column; an admin edit on
        // any of them means it is now this operator's data, not a stale a8n
        // seed, and must be left alone. The migration is run-once (sqlx
        // tracks it in `_sqlx_migrations`), so the delete sticks until the
        // operator sets the env vars, at which point the ON CONFLICT path
        // below re-inserts the row.
        let seed_redirect: Vec<String> = seed_redirect_uris
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let seed_plogout: Vec<String> = seed_post_logout.iter().map(|s| (*s).to_string()).collect();
        let cleared = sqlx::query(
            r#"
            DELETE FROM oauth_clients
            WHERE client_id = $1::uuid
              AND redirect_uris = $2
              AND post_logout_redirect_uris = $3
              AND audience = $4
              AND backchannel_logout_uri IS NOT DISTINCT FROM $5
            "#,
        )
        .bind(client_id)
        .bind(&seed_redirect)
        .bind(&seed_plogout)
        .bind(seed_audience)
        .bind(seed_backchannel_logout)
        .execute(pool)
        .await?;
        if cleared.rows_affected() > 0 {
            info!(
                client = name,
                "SPA OIDC client row cleared: no env override and row still matches the a8n seed"
            );
        }
        return Ok(());
    };
    // Optional: a client with no post-logout URIs upserts an empty array.
    let post_logout = secret_env(post_logout_var).unwrap_or_default();
    // an unset back-channel logout URI writes NULL so a wrongly
    // configured environment sends nothing rather than inheriting whatever
    // the migration seeded. The non-empty case is upserted as the string.
    let backchannel_logout = secret_env(backchannel_logout_var).filter(|v| !v.is_empty());

    let split_csv = |s: &str| -> Vec<String> {
        s.split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect()
    };
    let redirect_list = split_csv(&redirect_uris);
    let post_logout_list = split_csv(&post_logout);

    sqlx::query(
        r#"
        INSERT INTO oauth_clients (
            client_id, client_type, name,
            redirect_uris, post_logout_redirect_uris,
            allowed_scopes, allowed_grant_types,
            token_endpoint_auth_method, require_pkce,
            audience, access_token_ttl_seconds,
            backchannel_logout_uri
        ) VALUES (
            $1::uuid, 'public', $2,
            $3, $4,
            ARRAY['openid', 'email', 'offline_access'],
            ARRAY['authorization_code', 'refresh_token'],
            'none', TRUE,
            $5, 600,
            $6
        )
        ON CONFLICT (client_id) DO UPDATE SET
            redirect_uris = EXCLUDED.redirect_uris,
            post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris,
            audience = EXCLUDED.audience,
            backchannel_logout_uri = EXCLUDED.backchannel_logout_uri
        "#,
    )
    .bind(client_id)
    .bind(name)
    .bind(&redirect_list)
    .bind(&post_logout_list)
    .bind(&audience)
    .bind(backchannel_logout.as_deref())
    .execute(pool)
    .await?;

    info!(
        client = name,
        redirect_uris = ?redirect_list,
        audience = %audience,
        backchannel_logout_uri = ?backchannel_logout,
        "SPA OIDC client registered from environment"
    );

    Ok(())
}

// SPEC-9.5.9, SPEC-9.5.10
/// Reconcile the lets-chat confidential OIDC client for THIS environment.
/// Confidential analogue of `upsert_spa_oidc_client`: the static
/// migration `20260618032217_register_lets_chat_oidc_client.sql` seeds
/// env-blind staging (`chat.prod.example.com`) redirect/audience that reject the
/// callback on every other host, and a `client_secret_hash` shared across the
/// staging and prod bunyip DBs. This startup upsert is authoritative and
/// self-healing.
///
/// Keyed on the fixed `client_id` UUID, it `UPDATE`s the row the migration
/// pre-seeds (the migrator runs before this), writing `redirect_uris`,
/// `post_logout_redirect_uris`, and `audience` from the per-environment
/// `LETS_CHAT_REDIRECT_URIS` / `LETS_CHAT_POST_LOGOUT_REDIRECT_URIS` /
/// `LETS_CHAT_AUDIENCE` vars. `client_type` and `token_endpoint_auth_method`
/// are left at their migration values (confidential / client_secret_basic).
///
/// `LETS_CHAT_CLIENT_SECRET_HASH` (optional, an Argon2id PHC string) lets an
/// environment pin a DEDICATED client secret: `COALESCE` keeps the existing
/// (migration) hash when the var is unset, so staging stays on the shared
/// hash while prod overrides it. The hash is a verifier, not the secret; the
/// plaintext lives only in lets-chat's `LETS_CHAT_BUNYIP_SSO_CLIENT_SECRET`.
///
/// Gated on `LETS_CHAT_REDIRECT_URIS` + `LETS_CHAT_AUDIENCE` (skip + log when
/// unset, like the SPA path), so an environment that has not configured the
/// client never resurfaces a stale row.
async fn upsert_lets_chat_oidc_client(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    // Matches migration 20260618032217 and lets-chat's configured CLIENT_ID.
    let client_id = "b0000000-0000-4000-8000-00000000000c";

    let (Some(redirect_uris), Some(audience)) = (
        secret_env("LETS_CHAT_REDIRECT_URIS"),
        secret_env("LETS_CHAT_AUDIENCE"),
    ) else {
        // no env override in this environment. The migration seed
        // points at `chat.prod.example.com` and uses a known-shared client_secret
        // hash; a self-hoster who never set the env vars is left with a stale
        // client row that would both accept the known secret and redirect
        // callbacks to a host they do not control. Delete the row ONLY if it
        // still matches the migration seed on every URL-ish column AND the
        // client_secret_hash is still the shared seed (admin-set via
        // LETS_CHAT_CLIENT_SECRET_HASH overrides this check). The migration
        // is run-once (sqlx tracks it in `_sqlx_migrations`), so the delete
        // sticks until the operator sets the env vars.
        let seed_redirect: Vec<String> =
            vec!["https://chat.prod.example.com/auth/bunyip/callback".to_string()];
        let seed_plogout: Vec<String> = vec!["https://chat.prod.example.com".to_string()];
        let seed_audience = "https://chat.prod.example.com";
        let seed_secret_hash = "$argon2id$v=19$m=65536,t=3,p=4$gLBGXD23tryNkzHo142zRA$zO6k3LxNcC8xqyO+J844UySGuyfW8xPjNXLnTixoiI4";
        let cleared = sqlx::query(
            r#"
            DELETE FROM oauth_clients
            WHERE client_id = $1::uuid
              AND redirect_uris = $2
              AND post_logout_redirect_uris = $3
              AND audience = $4
              AND client_secret_hash = $5
            "#,
        )
        .bind(client_id)
        .bind(&seed_redirect)
        .bind(&seed_plogout)
        .bind(seed_audience)
        .bind(seed_secret_hash)
        .execute(pool)
        .await?;
        if cleared.rows_affected() > 0 {
            info!("lets-chat OIDC client row cleared: no env override and row still matches the a8n seed");
        }
        return Ok(());
    };
    let post_logout = secret_env("LETS_CHAT_POST_LOGOUT_REDIRECT_URIS").unwrap_or_default();
    // Optional per-environment dedicated secret. When unset, COALESCE below
    // preserves the migration's shared hash.
    let secret_hash = secret_env("LETS_CHAT_CLIENT_SECRET_HASH");

    let split_csv = |s: &str| -> Vec<String> {
        s.split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect()
    };
    let redirect_list = split_csv(&redirect_uris);
    let post_logout_list = split_csv(&post_logout);

    // UPDATE (not INSERT...ON CONFLICT): the row is guaranteed by the
    // migration, which the migrator applies before this reconcile runs. A
    // missing row would touch zero rows and is surfaced by the rows_affected
    // log below rather than silently inserting a malformed client.
    let result = sqlx::query(
        r#"
        UPDATE oauth_clients SET
            redirect_uris = $2,
            post_logout_redirect_uris = $3,
            audience = $4,
            client_secret_hash = COALESCE($5, client_secret_hash)
        WHERE client_id = $1::uuid
        "#,
    )
    .bind(client_id)
    .bind(&redirect_list)
    .bind(&post_logout_list)
    .bind(&audience)
    .bind(secret_hash.as_deref())
    .execute(pool)
    .await?;

    if result.rows_affected() == 0 {
        tracing::warn!(
            client_id,
            "lets-chat OIDC client row not found; migration 20260618032217 may not have applied"
        );
    } else {
        info!(
            redirect_uris = ?redirect_list,
            audience = %audience,
            secret_pinned = secret_hash.is_some(),
            "lets-chat OIDC client reconciled from environment"
        );
    }

    Ok(())
}

// SPEC-9.5.11
/// populate `applications.webhook_url` for `slug='mokosh'` from
/// the `MOKOSH_WEBHOOK_URL` env var, so `fan_out_account_deleted`
/// (bunyip-api/src/handlers/user.rs:694) actually POSTs the
/// `account_deleted` event to mokosh-server's receiver at
/// `POST /api/v1/bunyip/webhooks/account-deleted`. The seed migration
/// 20260603000020 inserted the mokosh row without a webhook_url, so the
/// fan-out's `if app.webhook_url.as_deref().is_none_or(str::is_empty)`
/// guard skipped every dispatch and the event never left bunyip. Same
/// env-driven-upsert pattern the OIDC clients above use, so staging and
/// production hosts (`api.msp.prod.example.com` vs `api.msp.psa.example`) can
/// share the code path without either being baked into a migration.
///
/// Skips when the env var is unset (dev boot without the compose env
/// keeps working; there is nothing to dispatch to locally). Warns when
/// the mokosh row is missing (probably an incomplete migration state);
/// does not fail boot on that either, so an operator does not lose the
/// hub on a bad seed.
// SPEC-9.5.15: env-driven override of the applications table's release-notes URLs
/// First slice: overwrite `applications.release_notes_url` on the
/// hosted `mokosh` and `drillmark` rows from env, so the seeded Forgejo URLs
/// in migration `20260713000020_add_application_release_notes_url.sql` are
/// not forced on a self-hoster whose releases live elsewhere. Each env var
/// unset leaves the migration's seeded value alone (admin can clear via the
/// admin UI); each env var set replaces the value in place.
async fn upsert_application_release_notes_urls(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    for (slug, env_var) in [
        ("mokosh", "MOKOSH_RELEASE_NOTES_URL"),
        ("drillmark", "DRILLMARK_RELEASE_NOTES_URL"),
    ] {
        let Some(url) = secret_env(env_var) else {
            // Silent here: the env inventory warns once at boot
            //, and these are optional per-deployment overrides.
            continue;
        };

        let rows = sqlx::query(
            r#"
            UPDATE applications
               SET release_notes_url = $1
             WHERE slug = $2
            "#,
        )
        .bind(&url)
        .bind(slug)
        .execute(pool)
        .await?
        .rows_affected();

        if rows == 0 {
            tracing::warn!(
                slug,
                env_var,
                "no applications row matched; release_notes_url left at its \
                 migration-seeded default. Expected the hosted-application seed \
                 migration to have run first."
            );
        } else {
            info!(
                slug,
                release_notes_url = %url,
                "applications.release_notes_url reconciled from environment"
            );
        }
    }
    Ok(())
}

/// Second slice: `applications.subdomain` for the two hosted apps
/// (Mokosh and Drillmark) is set per environment from `MOKOSH_SUBDOMAIN` /
/// `DRILLMARK_SUBDOMAIN`. When the env var is unset AND the stored subdomain
/// still matches the migration's a8n-specific seed, the column is set to
/// NULL: a fresh self-hoster boots with no launch tile linking to a bogus
/// host. An admin-edited value (anything other than the seed) is left alone.
///
/// The seed pair is `('msp', 'drillmark')`, from migrations
/// `20260603000020_seed_mokosh_hosted_application.sql` and
/// `20260604000010_seed_drillmark_hosted_application.sql`.
async fn upsert_hosted_application_subdomains(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    // (slug, env var, seed value the migration wrote)
    for (slug, env_var, seed) in [
        ("mokosh", "MOKOSH_SUBDOMAIN", "msp"),
        ("drillmark", "DRILLMARK_SUBDOMAIN", "drillmark"),
    ] {
        match secret_env(env_var) {
            Some(value) => {
                let rows = sqlx::query(
                    r#"
                    UPDATE applications
                       SET subdomain = $1
                     WHERE slug = $2
                    "#,
                )
                .bind(&value)
                .bind(slug)
                .execute(pool)
                .await?
                .rows_affected();
                if rows == 0 {
                    tracing::warn!(
                        slug,
                        env_var,
                        "no applications row matched; subdomain left at its \
                         migration-seeded default. Expected the hosted-application \
                         seed migration to have run first."
                    );
                } else {
                    info!(
                        slug,
                        subdomain = %value,
                        "applications.subdomain reconciled from environment"
                    );
                }
            }
            None => {
                // Only clear the a8n-specific seed, never an admin's edit.
                let rows = sqlx::query(
                    r#"
                    UPDATE applications
                       SET subdomain = NULL
                     WHERE slug = $1 AND subdomain = $2
                    "#,
                )
                .bind(slug)
                .bind(seed)
                .execute(pool)
                .await?
                .rows_affected();
                if rows > 0 {
                    info!(
                        slug,
                        seed,
                        "applications.subdomain cleared from the a8n-specific \
                         seed; the launch tile is invisible until \
                         an admin or an env var sets a real subdomain"
                    );
                }
            }
        }
    }
    Ok(())
}

async fn upsert_mokosh_webhook_url(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    let Some(url) = secret_env("MOKOSH_WEBHOOK_URL") else {
        // Silent here: the env inventory warns once at boot.
        return Ok(());
    };

    let rows = sqlx::query(
        r#"
        UPDATE applications
           SET webhook_url = $1
         WHERE slug = 'mokosh'
        "#,
    )
    .bind(&url)
    .execute(pool)
    .await?
    .rows_affected();

    if rows == 0 {
        tracing::warn!(
            "no applications row with slug='mokosh'; webhook_url not registered. \
             Expected seed migration 20260603000020_seed_mokosh_hosted_application \
             to have run first. Account-deleted dispatch to mokosh will not fire \
             until this is fixed."
        );
    } else {
        info!(
            webhook_url = %url,
            "mokosh applications.webhook_url reconciled from environment"
        );
    }

    Ok(())
}

// SPEC-9.5.4: operator message and exit 1, never a panic
/// Report a configuration error that only surfaces after the config has loaded
/// (a malformed value, or a feature resolved from the database), then exit
/// non-zero.
///
/// Same operator-facing shape as [`ConfigError::log_startup_report`]: one
/// `tracing::error!` naming the variable, the reason and the remedy. Never a
/// `panic!`, which prints a panic location and exits 101, reading as a bug
/// rather than as a configuration error.
fn fatal_config_error(env_var: &str, reason: &str, remedy: &str) -> ! {
    error!(
        env_var,
        "Startup configuration error: {env_var} is not usable - {reason}. {remedy}"
    );
    error!("Refusing to start: fix the configuration error above and restart");
    std::process::exit(1);
}

// SPEC-9.3.2
/// Initialize tracing subscriber with compact human-readable output, plus the
/// error-log capture layer that copies ERROR-level events into the
/// in-memory buffer backing the admin log view. The capture layer filters to
/// ERROR internally; ERROR outranks the usual `info`/`warn` verbosities, so the
/// shared `EnvFilter` admits those events to it in any normal configuration.
fn init_tracing(log_level: &str, error_log: bunyip_api::error_log::ErrorLogBuffer) {
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level));

    tracing_subscriber::registry()
        .with(env_filter)
        .with(tracing_subscriber::fmt::layer().compact())
        .with(bunyip_api::error_log::ErrorLogLayer::new(error_log))
        // count pool acquire timeouts as they cross the error
        // path, so exhaustion is a number rather than a scroll through logs.
        .with(bunyip_api::db_metrics::AcquireTimeoutLayer)
        .init();
}
