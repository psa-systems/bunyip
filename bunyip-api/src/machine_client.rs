//! `bunyip-api machine-client`, the supported way to provision the
//! credential a calling app presents to the mailer relay.
//!
//! A machine credential is an ordinary `oauth_clients` registration, so before
//! this command the only way to create one was a hand-written `INSERT` plus an
//! Argon2id hash produced out of band. That path shipped one registration that
//! was never completed (`20260502000048_register_mokosh_oidc_client.sql`), which
//! is what a documented-but-manual procedure costs.
//!
//! The verbs cover the whole life cycle: `register`, `rotate`, `disable` (the
//! revocation path the relay's `disabled_at IS NULL` lookup already honours) and
//! `list`. The hash is produced by [`hash_client_secret`], the function
//! `verify_machine_client` is written against, so provisioning and checking
//! agree on the format by construction.
//!
//! The plaintext secret exists only in this process and only inside the report
//! this module RETURNS: nothing here writes to a log, a file, or the database
//! except the hash. `main.rs` prints the returned report to stdout exactly once.
//! [`Secret`] redacts itself when formatted for debugging, and
//! `this_module_never_logs` fails the build if a logging or printing macro
//! appears here at all.

use std::fmt;

use anyhow::bail;
use bunyip_oidc::machine_client::{hash_client_secret, MACHINE_GRANT};
use bunyip_oidc::services::oidc_provider::generate_opaque_token;
use sqlx::{PgPool, Row};
use uuid::Uuid;

// SPEC-9.12.1
/// Printed with every parse failure, so a wrong verb or a missing flag names the
/// whole family rather than just the rule it broke.
pub const USAGE: &str = "\
usage: bunyip-api machine-client <verb>

  register --name <name> [--grant <grant>]... [--secret-key <key>]... [--config-key <key>]...
                                               register a calling app; prints its credential once
  rotate --client-id <uuid>                    replace the secret; prints the new one once
  disable --client-id <uuid>                   revoke the credential (the relay then answers 401)
  list                                         list every registration holding a machine credential
";

// SPEC-9.12.2
/// A parsed `machine-client` invocation.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Register {
        name: String,
        grants: Vec<String>,
        /// Host-secret keys this registration may read. Empty is
        /// the normal case and means it can read none.
        secret_keys: Vec<String>,
        /// Host-config keys this registration may read. Separate
        /// from the secrets list, so one registration reads facts and another
        /// reads secrets (separate entitlements).
        config_keys: Vec<String>,
    },
    Rotate {
        client_id: Uuid,
    },
    Disable {
        client_id: Uuid,
    },
    List,
}

// SPEC-9.12.6, SPEC-9.12.9: Debug must redact
/// A generated client secret.
///
/// The `Debug` impl redacts, so the value cannot reach a diagnostic through the
/// derive that every other struct here gets for free.
pub struct Secret(String);

impl Secret {
    /// A fresh 32-byte secret, the length `oidc_provider` issues its opaque
    /// tokens at.
    pub fn generate() -> Self {
        Self(generate_opaque_token(32))
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

/// The row `register` writes, split from the INSERT so the shape is testable
/// without a database.
///
/// Every field the relay's checks read is fixed here rather than passed in:
/// confidential, `client_secret_basic`, and [`MACHINE_GRANT`] always listed, so
/// a registration this command produces is usable at a machine endpoint by
/// construction. The URI and scope arrays stay empty: a machine credential
/// never runs a browser redirect flow.
#[derive(Debug, PartialEq, Eq)]
pub struct Registration {
    pub client_id: Uuid,
    pub name: String,
    pub client_type: &'static str,
    pub token_endpoint_auth_method: &'static str,
    pub allowed_grant_types: Vec<String>,
    /// The host-secret keys this registration may read, validated
    /// against the servable set so a typo is a usage error here rather than a
    /// 404 the calling app reports weeks later.
    pub allowed_secret_keys: Vec<String>,
    /// The host-config keys, same rule and its own list.
    pub allowed_config_keys: Vec<String>,
    pub audience: String,
}

// SPEC-9.12.4, SPEC-9.12.5
impl Registration {
    pub fn new(
        name: &str,
        extra_grants: &[String],
        secret_keys: &[String],
        config_keys: &[String],
        audience: &str,
    ) -> Self {
        let mut allowed_grant_types = vec![MACHINE_GRANT.to_string()];
        for grant in extra_grants {
            if !allowed_grant_types.iter().any(|g| g == grant) {
                allowed_grant_types.push(grant.clone());
            }
        }
        let allowed_secret_keys = deduplicate(secret_keys);
        let allowed_config_keys = deduplicate(config_keys);
        Self {
            client_id: Uuid::new_v4(),
            name: name.to_string(),
            client_type: "confidential",
            token_endpoint_auth_method: "client_secret_basic",
            allowed_grant_types,
            allowed_secret_keys,
            allowed_config_keys,
            audience: audience.to_string(),
        }
    }
}

/// Keep the first spelling of each key and drop the repeats, so a flag typed
/// twice is one entry rather than two.
fn deduplicate(keys: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for key in keys {
        if !out.iter().any(|existing| existing == key) {
            out.push(key.clone());
        }
    }
    out
}

// SPEC-9.12.3
/// Refuse a `--secret-key` this build cannot serve.
///
/// The allow-list is default-deny and the route answers 404 for a key it does
/// not know, so an unchecked typo here produces a registration that looks right
/// and fails in the calling app. Checked at registration, it is one line of
/// usage output instead.
fn validate_secret_keys(keys: &[String]) -> anyhow::Result<()> {
    validate_keys(keys, crate::host_secrets::HOST_SECRET_KEYS, "host secret")
}

// SPEC-9.12.3
/// The same check for the configuration list. Separate call,
/// separate servable set: a secret's key named with `--config-key` is a usage
/// error here, which is the earliest place the two registries can be told
/// apart.
fn validate_config_keys(keys: &[String]) -> anyhow::Result<()> {
    validate_keys(
        keys,
        crate::host_config::HOST_CONFIG_KEYS,
        "host configuration value",
    )
}

fn validate_keys(keys: &[String], servable: &[&str], what: &str) -> anyhow::Result<()> {
    for key in keys {
        if !servable.contains(&key.as_str()) {
            bail!(
                "machine-client register: {key:?} is not a {what} this deployment serves. \
                 Known keys: {}\n\n{USAGE}",
                servable.join(", ")
            );
        }
    }
    Ok(())
}

// SPEC-9.12.4
/// The audience an access token for this deployment would carry, derived from
/// `APP_URL` the same way the migration-registered clients spell it.
fn audience_for(base_url: &str) -> String {
    format!("{}/v1", base_url.trim_end_matches('/'))
}

// SPEC-9.12.2
/// Value of `--flag`, or `None` when the flag is absent or its value is missing.
///
/// A following token that itself starts with `--` counts as missing, so
/// `--name --grant x` is the usage error it looks like rather than a client
/// literally named `--grant`.
fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let idx = args.iter().position(|arg| arg == name)?;
    args.get(idx + 1)
        .map(String::as_str)
        .filter(|value| !value.starts_with("--"))
}

/// Every value of a repeatable `--flag`.
fn flag_values<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.iter()
        .enumerate()
        .filter(|(_, arg)| arg.as_str() == name)
        .filter_map(|(idx, _)| {
            args.get(idx + 1)
                .map(String::as_str)
                .filter(|value| !value.starts_with("--"))
        })
        .collect()
}

// SPEC-9.12.8
fn client_id_flag(args: &[String], verb: &str) -> anyhow::Result<Uuid> {
    let Some(raw) = flag_value(args, "--client-id") else {
        bail!("machine-client {verb} needs --client-id <uuid>\n\n{USAGE}");
    };
    match Uuid::parse_str(raw) {
        Ok(id) => Ok(id),
        Err(_) => bail!("machine-client {verb}: {raw:?} is not a UUID client_id\n\n{USAGE}"),
    }
}

/// Reject an argument the verb did not declare. A mistyped flag used to be
/// silently ignored, so `register --Grant admin` dropped the grant.
/// `tail` is the args AFTER the verb; `value_flags` take a value (and may
/// repeat); `bool_flags` are switches.
fn reject_unknown_in_verb(
    verb: &str,
    tail: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
) -> anyhow::Result<()> {
    let mut i = 0;
    while i < tail.len() {
        let arg = &tail[i];
        if value_flags.contains(&arg.as_str()) {
            i += 2;
            continue;
        }
        if bool_flags.contains(&arg.as_str()) {
            i += 1;
            continue;
        }
        bail!("machine-client {verb}: unexpected argument {arg:?}\n\n{USAGE}");
    }
    Ok(())
}

// SPEC-9.12.1
/// Parse the arguments after `machine-client`.
///
/// Every failure is an error carrying [`USAGE`]; no input is a no-op.
pub fn parse(args: &[String]) -> anyhow::Result<Command> {
    let Some(verb) = args.first() else {
        bail!("machine-client needs a verb\n\n{USAGE}");
    };
    let tail = &args[1..];
    match verb.as_str() {
        "register" => {
            reject_unknown_in_verb(
                "register",
                tail,
                &["--name", "--grant", "--secret-key", "--config-key"],
                &[],
            )?;
            let Some(name) = flag_value(args, "--name") else {
                bail!("machine-client register needs --name <name>\n\n{USAGE}");
            };
            let secret_keys: Vec<String> = flag_values(args, "--secret-key")
                .into_iter()
                .map(str::to_string)
                .collect();
            validate_secret_keys(&secret_keys)?;
            let config_keys: Vec<String> = flag_values(args, "--config-key")
                .into_iter()
                .map(str::to_string)
                .collect();
            validate_config_keys(&config_keys)?;
            Ok(Command::Register {
                name: name.to_string(),
                grants: flag_values(args, "--grant")
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                secret_keys,
                config_keys,
            })
        }
        "rotate" => {
            reject_unknown_in_verb("rotate", tail, &["--client-id"], &[])?;
            Ok(Command::Rotate {
                client_id: client_id_flag(args, "rotate")?,
            })
        }
        "disable" => {
            reject_unknown_in_verb("disable", tail, &["--client-id"], &[])?;
            Ok(Command::Disable {
                client_id: client_id_flag(args, "disable")?,
            })
        }
        "list" => {
            reject_unknown_in_verb("list", tail, &[], &[])?;
            Ok(Command::List)
        }
        other => bail!("unknown machine-client verb {other:?}\n\n{USAGE}"),
    }
}

/// Run one `machine-client` invocation and return the report for stdout.
pub async fn run(pool: &PgPool, base_url: &str, args: &[String]) -> anyhow::Result<String> {
    match parse(args)? {
        Command::Register {
            name,
            grants,
            secret_keys,
            config_keys,
        } => register(pool, &name, &grants, &secret_keys, &config_keys, base_url).await,
        Command::Rotate { client_id } => rotate(pool, client_id).await,
        Command::Disable { client_id } => disable(pool, client_id).await,
        Command::List => list(pool).await,
    }
}

// SPEC-9.12.9
/// The one place the plaintext is rendered, and it is rendered into the report
/// the caller prints once. Nothing writes it anywhere else.
fn credential_report(action: &str, name: &str, client_id: Uuid, secret: &Secret) -> String {
    format!(
        "{action} machine client {name:?}\n  client_id: {client_id}\n  secret:    {}\n\n\
         The secret is shown once and is not stored; copy it into the calling app's secret store now.\n",
        secret.expose()
    )
}

// SPEC-9.12.4, SPEC-9.12.5, SPEC-9.12.6: only the hash is stored
async fn register(
    pool: &PgPool,
    name: &str,
    grants: &[String],
    secret_keys: &[String],
    config_keys: &[String],
    base_url: &str,
) -> anyhow::Result<String> {
    let registration = Registration::new(
        name,
        grants,
        secret_keys,
        config_keys,
        &audience_for(base_url),
    );
    let secret = Secret::generate();
    let hash = hash_client_secret(secret.expose()).await?;

    sqlx::query(
        r#"
        INSERT INTO oauth_clients (
            client_id, client_secret_hash, client_type, name,
            redirect_uris, post_logout_redirect_uris,
            allowed_scopes, allowed_grant_types, allowed_secret_keys,
            allowed_config_keys, token_endpoint_auth_method, require_pkce, audience
        ) VALUES (
            $1, $2, $3, $4,
            ARRAY[]::TEXT[], ARRAY[]::TEXT[],
            ARRAY[]::TEXT[], $5, $6, $7,
            $8, TRUE, $9
        )
        "#,
    )
    .bind(registration.client_id)
    .bind(&hash)
    .bind(registration.client_type)
    .bind(&registration.name)
    .bind(&registration.allowed_grant_types)
    .bind(&registration.allowed_secret_keys)
    .bind(&registration.allowed_config_keys)
    .bind(registration.token_endpoint_auth_method)
    .bind(&registration.audience)
    .execute(pool)
    .await?;

    Ok(credential_report(
        "registered",
        &registration.name,
        registration.client_id,
        &secret,
    ))
}

/// `(name, token_endpoint_auth_method, disabled)` for an existing registration.
async fn load(pool: &PgPool, client_id: Uuid) -> anyhow::Result<(String, String, bool)> {
    let row = sqlx::query(
        "SELECT name, token_endpoint_auth_method, disabled_at FROM oauth_clients WHERE client_id = $1",
    )
    .bind(client_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        bail!("no registration with client_id {client_id}");
    };
    Ok((
        row.try_get("name")?,
        row.try_get("token_endpoint_auth_method")?,
        row.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("disabled_at")?
            .is_some(),
    ))
}

// SPEC-9.12.7
async fn rotate(pool: &PgPool, client_id: Uuid) -> anyhow::Result<String> {
    let (name, auth_method, disabled) = load(pool, client_id).await?;
    if auth_method != "client_secret_basic" {
        bail!(
            "registration {client_id} ({name:?}) authenticates with {auth_method:?}; \
             it holds no machine credential to rotate"
        );
    }
    if disabled {
        // `disable` is the revocation path and it is terminal: a rotated secret
        // on a disabled row would still answer 401, so say so instead of
        // printing a credential that cannot work.
        bail!(
            "registration {client_id} ({name:?}) is disabled; register a new machine client \
             instead of rotating a revoked one"
        );
    }

    let secret = Secret::generate();
    let hash = hash_client_secret(secret.expose()).await?;
    sqlx::query("UPDATE oauth_clients SET client_secret_hash = $1 WHERE client_id = $2")
        .bind(&hash)
        .bind(client_id)
        .execute(pool)
        .await?;

    Ok(credential_report("rotated", &name, client_id, &secret))
}

// SPEC-9.12.8
async fn disable(pool: &PgPool, client_id: Uuid) -> anyhow::Result<String> {
    let (name, _, disabled) = load(pool, client_id).await?;
    if disabled {
        return Ok(format!(
            "registration {client_id} ({name:?}) was already disabled; nothing changed\n"
        ));
    }
    sqlx::query("UPDATE oauth_clients SET disabled_at = NOW() WHERE client_id = $1")
        .bind(client_id)
        .execute(pool)
        .await?;
    Ok(format!(
        "disabled machine client {name:?} ({client_id}); the relay now answers 401 for it\n"
    ))
}

// SPEC-9.12.10
async fn list(pool: &PgPool) -> anyhow::Result<String> {
    let rows = sqlx::query(
        r#"
        SELECT client_id, name, allowed_grant_types, disabled_at
        FROM oauth_clients
        WHERE client_type = 'confidential'
        ORDER BY name
        "#,
    )
    .fetch_all(pool)
    .await?;

    if rows.is_empty() {
        return Ok(
            "no confidential registrations; nothing holds a machine credential\n".to_string(),
        );
    }

    let mut out = format!("{:<38}{:<24}{:<10}grants\n", "client_id", "name", "state");
    for row in rows {
        let client_id: Uuid = row.try_get("client_id")?;
        let name: String = row.try_get("name")?;
        let grants: Vec<String> = row.try_get("allowed_grant_types")?;
        let disabled = row
            .try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("disabled_at")?
            .is_some();
        let state = if disabled { "disabled" } else { "active" };
        // `Uuid`'s Display ignores the formatter's width, so pad the string.
        out.push_str(&format!(
            "{:<38}{name:<24}{state:<10}{}\n",
            client_id.to_string(),
            grants.join(",")
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn register_takes_a_name_and_defaults_to_the_machine_grant() {
        assert_eq!(
            parse(&args(&["register", "--name", "mokosh-server"])).unwrap(),
            Command::Register {
                name: "mokosh-server".to_string(),
                grants: Vec::new(),
                secret_keys: Vec::new(),
                config_keys: Vec::new(),
            }
        );
    }

    #[test]
    fn register_collects_every_repeated_grant() {
        let parsed = parse(&args(&[
            "register",
            "--name",
            "app",
            "--grant",
            "client_credentials",
            "--grant",
            "refresh_token",
        ]))
        .unwrap();
        assert_eq!(
            parsed,
            Command::Register {
                name: "app".to_string(),
                grants: vec![
                    "client_credentials".to_string(),
                    "refresh_token".to_string()
                ],
                secret_keys: Vec::new(),
                config_keys: Vec::new(),
            }
        );
    }

    #[test]
    fn rotate_and_disable_parse_their_client_id() {
        let id = Uuid::new_v4();
        assert_eq!(
            parse(&args(&["rotate", "--client-id", &id.to_string()])).unwrap(),
            Command::Rotate { client_id: id }
        );
        assert_eq!(
            parse(&args(&["disable", "--client-id", &id.to_string()])).unwrap(),
            Command::Disable { client_id: id }
        );
        assert_eq!(parse(&args(&["list"])).unwrap(), Command::List);
    }

    #[test]
    fn a_mistyped_verb_flag_is_an_error_naming_itself() {
        let err = parse(&args(&[
            "register",
            "--name",
            "app",
            "--Grant",
            "client_credentials",
        ]))
        .unwrap_err()
        .to_string();
        assert!(err.contains("--Grant"), "names the mistyped flag: {err}");
        assert!(err.contains("register"), "names the verb: {err}");
    }

    #[test]
    fn stray_positional_on_list_is_an_error() {
        let err = parse(&args(&["list", "everything"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("everything"));
    }

    #[test]
    fn every_bad_invocation_is_an_error_carrying_the_usage() {
        // No verb, an unknown verb, a missing flag, a flag whose value is the
        // next flag, and an unparseable UUID: none of these may be a no-op.
        let bad = [
            args(&[]),
            args(&["provision", "--name", "app"]),
            args(&["register"]),
            args(&["register", "--name"]),
            args(&["register", "--name", "--grant"]),
            args(&["rotate"]),
            args(&["rotate", "--client-id", "not-a-uuid"]),
            args(&["disable"]),
        ];
        for invocation in bad {
            let err = parse(&invocation)
                .expect_err(&format!("{invocation:?} must not parse"))
                .to_string();
            assert!(err.contains("machine-client"), "names the family: {err}");
            assert!(
                err.contains("usage: bunyip-api"),
                "carries the usage: {err}"
            );
        }
    }

    /// A registration that names host-secret keys carries them,
    /// de-duplicated, and one that names none carries an empty allow-list.
    #[test]
    fn register_collects_every_secret_key_and_defaults_to_none() {
        let parsed = parse(&args(&[
            "register",
            "--name",
            "mokosh-host-secrets",
            "--secret-key",
            "mokosh/google_oauth_client",
            "--secret-key",
            "mokosh/google_oauth_client",
        ]))
        .unwrap();
        assert_eq!(
            parsed,
            Command::Register {
                name: "mokosh-host-secrets".to_string(),
                grants: Vec::new(),
                secret_keys: vec![
                    "mokosh/google_oauth_client".to_string(),
                    "mokosh/google_oauth_client".to_string()
                ],
                config_keys: Vec::new(),
            },
            "the parse keeps what was typed; the registration de-duplicates"
        );
        let reg = Registration::new(
            "mokosh-host-secrets",
            &[],
            &[
                "mokosh/google_oauth_client".to_string(),
                "mokosh/google_oauth_client".to_string(),
            ],
            &[],
            "https://bunyip.test/v1",
        );
        assert_eq!(
            reg.allowed_secret_keys,
            vec!["mokosh/google_oauth_client".to_string()],
            "one entry, however many times it was typed"
        );
        assert!(
            Registration::new("app", &[], &[], &[], "https://bunyip.test/v1")
                .allowed_secret_keys
                .is_empty(),
            "default-deny: a registration that names no key can read none"
        );
    }

    /// The two lists are separate, and naming one registry's key
    /// with the other's flag is a usage error here.
    ///
    /// That refusal is the earliest place the entitlement split can be
    /// enforced: an operator who registers a configuration reader with
    /// `--secret-key mokosh/abuse_contact_email` otherwise gets a credential
    /// that reads nothing and a 404 to chase.
    #[test]
    fn the_secret_and_config_allow_lists_are_separate() {
        let parsed = parse(&args(&[
            "register",
            "--name",
            "mokosh-host-config",
            "--config-key",
            "mokosh/abuse_contact_email",
        ]))
        .unwrap();
        assert_eq!(
            parsed,
            Command::Register {
                name: "mokosh-host-config".to_string(),
                grants: Vec::new(),
                secret_keys: Vec::new(),
                config_keys: vec!["mokosh/abuse_contact_email".to_string()],
            }
        );

        for (flag, key) in [
            ("--secret-key", "mokosh/abuse_contact_email"),
            ("--config-key", "mokosh/google_oauth_client"),
        ] {
            let err = parse(&args(&["register", "--name", "app", flag, key]))
                .expect_err("one registry's key is not the other's");
            assert!(
                err.to_string().contains(key),
                "the refusal names what was asked for: {err}"
            );
        }
    }

    /// A key this build cannot serve is a usage error at registration, not a
    /// 404 the calling app reports weeks later.
    #[test]
    fn a_secret_key_that_is_not_servable_is_refused_with_the_known_keys() {
        let err = parse(&args(&[
            "register",
            "--name",
            "app",
            "--secret-key",
            "mokosh/google_oauth_clientt",
        ]))
        .expect_err("a typo is refused");
        let message = err.to_string();
        assert!(
            message.contains("mokosh/google_oauth_client"),
            "the refusal lists what it could have meant: {message}"
        );
        assert!(message.contains("usage:"), "and carries the usage");
    }

    #[test]
    fn a_registration_is_confidential_basic_and_lists_the_machine_grant() {
        let reg = Registration::new("mokosh-server", &[], &[], &[], "https://bunyip.test/v1");
        assert_eq!(reg.client_type, "confidential");
        assert_eq!(reg.token_endpoint_auth_method, "client_secret_basic");
        assert_eq!(reg.allowed_grant_types, vec![MACHINE_GRANT.to_string()]);
        assert_eq!(reg.audience, "https://bunyip.test/v1");
        assert_eq!(reg.name, "mokosh-server");
    }

    #[test]
    fn extra_grants_are_appended_and_never_displace_the_machine_grant() {
        let reg = Registration::new(
            "app",
            &["refresh_token".to_string(), MACHINE_GRANT.to_string()],
            &[],
            &[],
            "https://bunyip.test/v1",
        );
        assert_eq!(
            reg.allowed_grant_types,
            vec![MACHINE_GRANT.to_string(), "refresh_token".to_string()],
            "the machine grant is listed once, first"
        );
    }

    #[test]
    fn the_audience_is_the_deployment_url_with_one_slash() {
        assert_eq!(
            audience_for("https://bunyip.test"),
            "https://bunyip.test/v1"
        );
        assert_eq!(
            audience_for("https://bunyip.test/"),
            "https://bunyip.test/v1"
        );
    }

    #[test]
    fn a_secret_redacts_itself_in_diagnostics() {
        let secret = Secret::generate();
        assert!(!secret.expose().is_empty());
        assert_eq!(format!("{secret:?}"), "Secret(redacted)");
        assert!(!format!("{secret:?}").contains(secret.expose()));
    }

    #[test]
    fn the_report_shows_the_secret_once() {
        let secret = Secret::generate();
        let id = Uuid::new_v4();
        let report = credential_report("registered", "app", id, &secret);
        assert_eq!(
            report.matches(secret.expose()).count(),
            1,
            "the plaintext appears exactly once: {report}"
        );
        assert!(report.contains(&id.to_string()));
    }

    #[test]
    fn this_module_never_logs() {
        // The plaintext secret lives in this module, so the module emits no
        // diagnostics at all: `main.rs` prints the returned report and nothing
        // else ever sees the value.
        let source = include_str!("machine_client.rs");
        let production = source
            .split_once("#[cfg(test)]")
            .expect("the test module marks the end of the production half")
            .0;
        for macro_name in [
            "info!(",
            "warn!(",
            "error!(",
            "debug!(",
            "trace!(",
            "println!",
            "print!",
            "eprintln!",
            "eprint!",
            "dbg!(",
        ] {
            assert!(
                !production.contains(macro_name),
                "{macro_name} must not appear in machine_client.rs"
            );
        }
    }
}
