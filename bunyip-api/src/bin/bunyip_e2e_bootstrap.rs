//! bunyip-e2e-bootstrap - seed the E2E accounts by loading the committed
//! `seed/e2e.json` template through the file-driven seed loader (
//! formerly a hardcoded upsert in this bin).
//!
//! Standalone binary the Playwright suite relies on. It seeds the
//! two accounts the suite logs in as:
//!   - `e2e-user@dev.example.net`  (subscriber)
//!   - `e2e-admin@dev.example.net` (admin)
//!
//! The accounts, their roles, and the password source now live in the committed
//! `seed/e2e.json`, not in this bin. Both share one Argon2 password the loader
//! reads from `BUNYIP_E2E_TEST_USER_PASSWORD` (via the template's `password_env`;
//! the `_FILE` secret convention is honoured), so the plaintext never lives in a
//! fixture or the repo. CI injects it from Infisical `/bunyip/e2e/test_user_password`.
//!
//! Safety: refuses to run unless BOTH of these hold, so it can never touch a
//! production database:
//!   1. `BUNYIP_E2E_BOOTSTRAP_ALLOW=true`
//!   2. a non-production `ENVIRONMENT`. `Config` defaults it to `production` when
//!      unset, so "unset" is treated as production and blocked.
//!
//! The template scopes its `owns` to the two exact emails, so `--cleanup` (a
//! seed reset) can only ever delete those two accounts.
//!
//! Usage:
//!   bunyip-e2e-bootstrap                seed / refresh the accounts (idempotent)
//!   bunyip-e2e-bootstrap --dry-run      validate the template, write nothing
//!   bunyip-e2e-bootstrap --cleanup      delete the accounts (their `owns` scope)
//!   bunyip-e2e-bootstrap --enable-2fa   also enroll a preset TOTP secret
//!                                       (BUNYIP_E2E_TOTP_SECRET) + enable 2FA
//!   bunyip-e2e-bootstrap --help         show this message

use std::time::Duration;

use anyhow::{bail, Context};
use sqlx::postgres::PgPoolOptions;

use bunyip_api::config::{secret_env, Config};
use bunyip_api::repositories::UserRepository;
use bunyip_api::services::TotpService;
use bunyip_api::{e2e_account_emails, seed};

/// The committed E2E seed template: the two accounts, owning their exact emails,
/// sourcing the shared password from `BUNYIP_E2E_TEST_USER_PASSWORD`.
const E2E_TEMPLATE: &str = include_str!("../../seed/e2e.json");

/// Stands in for `BUNYIP_E2E_ACCOUNT_DOMAIN` in the committed template.
const E2E_DOMAIN_PLACEHOLDER: &str = "e2e.invalid";

fn render_template(domain: &str) -> String {
    E2E_TEMPLATE.replace(E2E_DOMAIN_PLACEHOLDER, domain)
}

struct Options {
    cleanup: bool,
    dry_run: bool,
    enable_2fa: bool,
}

// SPEC-9.19.1
fn parse_args() -> anyhow::Result<Options> {
    let mut opts = Options {
        cleanup: false,
        dry_run: false,
        enable_2fa: false,
    };
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--cleanup" => opts.cleanup = true,
            "--dry-run" => opts.dry_run = true,
            "--enable-2fa" => opts.enable_2fa = true,
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => bail!("unknown argument: {other} (try --help)"),
        }
    }
    Ok(opts)
}

fn print_help() {
    println!(
        "bunyip-e2e-bootstrap - seed the E2E test accounts from seed/e2e.json\n\n\
         USAGE:\n\
         \x20   bunyip-e2e-bootstrap [--cleanup] [--dry-run] [--enable-2fa] [--help]\n\n\
         FLAGS:\n\
         \x20   --cleanup     delete the test accounts (the template's owns scope)\n\
         \x20   --dry-run     validate the template and print the action, write nothing\n\
         \x20   --enable-2fa  enroll a preset TOTP secret on the seeded accounts and\n\
         \x20                 enable 2FA (reads BUNYIP_E2E_TOTP_SECRET, base32)\n\
         \x20   --help        show this message\n\n\
         Requires BUNYIP_E2E_BOOTSTRAP_ALLOW=true, BUNYIP_E2E_ACCOUNT_DOMAIN and a\n\
         non-production ENVIRONMENT.\n\
         The shared password is read from BUNYIP_E2E_TEST_USER_PASSWORD; --enable-2fa\n\
         additionally reads BUNYIP_E2E_TOTP_SECRET and needs the same APP_ENCRYPTION_KEY\n\
         the API uses (run it in the API container)."
    );
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opts = parse_args()?;

    // Config::from_env() loads .env, requires DATABASE_URL, and resolves
    // ENVIRONMENT (defaulting to "production" when unset).
    let config = Config::from_env().context("failed to load configuration")?;

    // SPEC-9.19.2: guards run before any database connection
    enforce_guards(&config)?;

    // Parse + validate the committed template up front (this is also the whole
    // of the dry-run's work).
    // SPEC-9.19.3
    let emails = e2e_account_emails()
        .context("set BUNYIP_E2E_ACCOUNT_DOMAIN to the email domain of the E2E accounts")?;
    let (_, domain) = emails[0]
        .split_once('@')
        .context("E2E account email has no domain")?;
    let file = seed::parse(&render_template(domain))
        .map_err(|e| anyhow::anyhow!("e2e.json template is invalid: {e}"))?;

    if opts.dry_run {
        let owns = file.effective_owns();
        if opts.cleanup {
            println!("[dry-run] would delete the E2E accounts {:?}", owns.emails);
        } else {
            println!(
                "[dry-run] would seed {} E2E accounts from the template",
                file.users.len()
            );
            if opts.enable_2fa {
                println!("[dry-run] would enroll a preset TOTP secret (BUNYIP_E2E_TOTP_SECRET) and enable 2FA on those accounts");
            }
        }
        return Ok(());
    }

    // SPEC-9.19.4
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await
        .context("failed to connect to the database")?;

    // Migrations are owned by api startup; this tool only seeds rows, so it does
    // not run them (avoids racing the api's migrator in CI).

    if opts.cleanup {
        let s = seed::reset(&pool, &file.effective_owns())
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
        println!(
            "cleaned up: removed {} accounts, {} feedback",
            s.users, s.feedback
        );
    } else {
        let s = seed::load(&pool, &file)
            .await
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
        println!("seeded {} E2E accounts", s.users);

        if opts.enable_2fa {
            enroll_2fa(&pool, &config, &emails).await?;
        }
    }

    Ok(())
}

// SPEC-9.19.5
/// Enroll a PRESET base32 TOTP secret (from `BUNYIP_E2E_TOTP_SECRET`) on every
/// seeded E2E account and enable 2FA, so a re-seed keeps a STABLE TOTP secret
/// that the shared Forgejo `E2E_*_TOTP_SECRET` already matches - no
/// interactive enrollment and no per-wipe secret rotation. Reuses the app's
/// `TotpService`, so the secret is encrypted under the SAME `APP_ENCRYPTION_KEY`
/// the API decrypts with; run this in the API container so that env is present.
/// Idempotent: re-running re-enrolls the same secret and re-enables 2FA.
async fn enroll_2fa(
    pool: &sqlx::PgPool,
    config: &Config,
    emails: &[String; 2],
) -> anyhow::Result<()> {
    // Guard the silent footgun: with APP_ENCRYPTION_KEY unset, Config falls back
    // to the all-zero DEV key in a non-production env (which the bootstrap
    // requires). Encrypting the E2E secret under that while the API uses a real
    // key yields a secret the API cannot decrypt, so 2FA login would break with
    // no error surfaced here. Refuse instead of enrolling an unusable secret.
    if config.app_encryption_key == [0u8; 32] {
        bail!(
            "--enable-2fa needs APP_ENCRYPTION_KEY set to the API's key (run in the API \
             container); refusing to enroll under the all-zero dev key"
        );
    }
    let secret = secret_env("BUNYIP_E2E_TOTP_SECRET")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .context("--enable-2fa requires BUNYIP_E2E_TOTP_SECRET (a base32 TOTP secret) to be set")?;

    let totp = TotpService::new(config.app_key_set(), config.app_name.clone(), pool.clone());

    let mut enrolled = 0usize;
    for email in emails {
        let user = UserRepository::find_by_email(pool, email)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_context(|| format!("seeded account {email} not found for 2FA enrollment"))?;
        totp.enroll_preset(user.id, &secret)
            .await
            .map_err(|e| anyhow::anyhow!("2FA enrollment for {email} failed: {e}"))?;
        enrolled += 1;
    }
    println!("enabled 2FA (preset TOTP secret) on {enrolled} E2E account(s)");
    Ok(())
}

// SPEC-9.19.2
/// Refuse to run against anything that could be production. Both checks live
/// here so a single missing guard cannot let the tool through.
///
/// Residual risk (accepted): the gate keys on `ENVIRONMENT`, not on
/// `DATABASE_URL`. A misconfiguration that sets a non-production `ENVIRONMENT`
/// while pointing `DATABASE_URL` at a production database would NOT be caught
/// here. Validating that would mean teaching the tool which DB hosts are
/// production, which is brittle and drifts. The blast radius is bounded: the
/// template owns only the two `e2e-*` emails and `--cleanup` deletes
/// exactly those (the reset guardrail forbids a whole-domain delete of a
/// non-reserved domain), so a misfire cannot harm real user data.
fn enforce_guards(config: &Config) -> anyhow::Result<()> {
    let allowed = secret_env("BUNYIP_E2E_BOOTSTRAP_ALLOW")
        .map(|v| v.trim() == "true")
        .unwrap_or(false);
    if !allowed {
        bail!("refusing to run: set BUNYIP_E2E_BOOTSTRAP_ALLOW=true to confirm this is a test environment");
    }

    let env_name = config.environment.trim();
    // `ENVIRONMENT` has exactly one production spelling, `production`
    // There is no `prod` variant to recognize.
    let prod_like = env_name.is_empty() || env_name.eq_ignore_ascii_case("production");
    if prod_like {
        bail!(
            "refusing to run: ENVIRONMENT is '{}' (production-like or unset); E2E bootstrap is non-production only",
            config.environment
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::render_template;

    #[test]
    fn e2e_template_is_valid_and_email_scoped() {
        let f = bunyip_api::seed::parse(&render_template("accounts.example.com"))
            .expect("e2e.json must be a valid seed file");
        assert_eq!(f.users.len(), 2);
        assert!(
            f.users
                .iter()
                .all(|u| u.password_env.as_deref() == Some("BUNYIP_E2E_TEST_USER_PASSWORD")),
            "both accounts source the password from the env var, not a committed literal"
        );
        let owns = f.effective_owns();
        // Scoped by the two exact emails, never a whole domain, so a reset can
        // only ever reclaim these two accounts (the guardrail forbids a
        // whole-domain reset of a real domain).
        assert!(owns.domains.is_empty());
        assert_eq!(owns.emails.len(), 2);
        assert!(owns.covers("e2e-user@accounts.example.com"));
        assert!(owns.covers("e2e-admin@accounts.example.com"));
    }
}
