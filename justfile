# General Task Runner

# Two deployables: bunyip-api (actix backend, musl-static image) and
# bunyip-web (Axum SSR frontend, glibc image with bun + tailwind). The
# backend consumes the dunite git dependency
# (https://dev.a8n.run/psa-systems/dunite); it is anonymously readable, so
# builds need no token, but an optional DUNITE_GIT_TOKEN is honoured.

# SPEC-14.13.1: shared recipes come from the common submodule
# The hook, release and tree-ownership recipes come from psa-systems/common,
# vendored as the `common` submodule; run `git submodule update --init` in a
# fresh clone or the import below is a parse error. Configure the shared
# recipes through the variables here and never shadow them: `check-justfile`
# fails the hook and CI when a common-owned recipe is redefined locally.
set allow-duplicate-recipes := true

# Names the service in common's image tags and cargo cache volumes.
app := "bunyip"

# compose.dev.yml's dev service is `api` (postgres/web are the other two), so
# the shared pre-commit runs its cargo steps there rather than in `app`.
compose_service := "api"

# Builder image for ad-hoc container runs; the registry comes from common so it is not repeated here.
builder_image := replace_regex(rust_builder_image, ':[^:/]*$', ':v1.5.0-rust1.100.1-trixie')

# SPEC-14.13.1: host-owned bind sources
# Directories the daemon would create root-owned while resolving a dev-stack
# mount, which then fails check-tree-ownership. Two shapes here: the
# ./secrets/oidc bind SOURCE (Cause 1), and the ./target and
# ./bunyip-web/node_modules mount points that compose.dev.yml nests under the
# .:/app bind (the cargo-target and web-node-modules named volumes, Cause 2).
# Declaring them makes common's ensure-bind-sources create each host-owned, and
# repair an empty root-owned one, before any container starts (for the
# bind source, for the named-volume mount points).
dev_bind_sources := "secrets/oidc target bunyip-web/node_modules"

# Mirrors .forgejo/workflows/check.yml's check-secrets `kingfisher_skip_regex`
# input, so the local commit-msg secrets scan agrees with CI's full-history one
# and does not flag the whole-token fixture values SPEC-3.6.3 documents (an
# unqualified kingfisher run otherwise fails on any commit that merely touches
# docs/specification.md, since those fixtures are already tracked there).
secrets_kingfisher_skip_regex := '(^(\(\$pg_pass\)|CHANGE_ME|devpassword|nobody|nominal|pw|fixturepw_bunyip_only_nope|[rs]k_live_abcdefgh1234|rk_test_abcdefgh5678|sk_live_MIDDLE[s]ecretMATERIAL1234)$|MC4CAQAwBQYDK2VwBCIEIJ5gHv/Vi3V0Lk0k3jHN10sqRZ68P8fkNuLnF\+sNtVKR)'

# Path excludes mirror `kingfisher_excludes` in `.forgejo/workflows/check.yml`.
# `common/.forgejo/workflows/self-check.yml` carries common's own `nominal:nominal@`
# scan fixture; it enters bunyip's working tree only via the submodule and
# never as a blob in bunyip's own history, so a path exclude is sufficient.
secrets_kingfisher_excludes := "common/.forgejo/workflows/self-check.yml common/justfile"

# Migrations live under bunyip-api, not the repo root common defaults to.
migrations_dir := "bunyip-api/migrations"

# One-time in-place scrub (scripts/update-scrubbed-migration-checksums.nu); delete once on main.
migration_rename_allowed := "bunyip-api/migrations/20260417000040_create_oidc_clients.sql bunyip-api/migrations/20260502000048_register_mokosh_oidc_client.sql bunyip-api/migrations/20260601000041_download_artifact_source.sql bunyip-api/migrations/20260602000050_seed_distribution_catalog.sql bunyip-api/migrations/20260603000010_register_mokosh_apps_and_drillmark_oidc_clients.sql bunyip-api/migrations/20260603000020_seed_mokosh_hosted_application.sql bunyip-api/migrations/20260604000010_seed_drillmark_hosted_application.sql bunyip-api/migrations/20260605000010_create_application_entitlements.sql bunyip-api/migrations/20260611000010_create_stripe_webhook_events.sql bunyip-api/migrations/20260612000010_create_oauth_client_user_tenants.sql bunyip-api/migrations/20260612000020_oauth_codes_selected_tenant_id.sql bunyip-api/migrations/20260612000030_refresh_tokens_selected_tenant_id.sql bunyip-api/migrations/20260614000010_create_application_groups.sql bunyip-api/migrations/20260617000010_create_trusted_devices.sql bunyip-api/migrations/20260618032217_register_lets_chat_oidc_client.sql bunyip-api/migrations/20260618061153_add_user_profile_fields.sql bunyip-api/migrations/20260618073849_add_profile_phone_scopes_to_existing_clients.sql bunyip-api/migrations/20260618073850_strip_profile_phone_from_granted_scopes.sql bunyip-api/migrations/20260625000010_create_account_delete_dispatch_failures.sql bunyip-api/migrations/20260625000020_stripe_webhook_events_processing_status.sql bunyip-api/migrations/20260626000010_add_user_trial_flag.sql bunyip-api/migrations/20260629000010_oauth_auth_code_user_cascade.sql bunyip-api/migrations/20260701000010_refresh_family_auth_time.sql bunyip-api/migrations/20260701000020_refresh_family_acr_amr.sql bunyip-api/migrations/20260702000010_email_permanent_reservation.sql bunyip-api/migrations/20260703000010_normalize_user_emails_lowercase.sql bunyip-api/migrations/20260708000010_create_auto_ban_config.sql bunyip-api/migrations/20260708000020_create_email_config.sql bunyip-api/migrations/20260708000030_add_checkout_config_to_stripe.sql bunyip-api/migrations/20260710000010_add_first_party_to_oauth_clients.sql bunyip-api/migrations/20260710000030_add_pending_totp_secret.sql bunyip-api/migrations/20260713000010_rls_self_service_tables.sql bunyip-api/migrations/20260713000020_add_application_release_notes_url.sql bunyip-api/migrations/20260714000010_add_login_location_alerts.sql bunyip-api/migrations/20260715000010_fix_applications_catalog_names_and_vervain.sql bunyip-api/migrations/20260715000020_login_approval_and_devices.sql bunyip-api/migrations/20260716000010_login_approval_challenge_jti.sql bunyip-api/migrations/20260720000010_create_application_versions.sql bunyip-api/migrations/20260721000010_create_application_docs.sql bunyip-api/migrations/20260721000020_seed_mokosh_setup_docs.sql bunyip-api/migrations/20260721000030_seed_mokosh_quickstart.sql bunyip-api/migrations/20260728000010_add_user_avatars.sql bunyip-api/migrations/20260729000010_oauth_client_logo_and_named_mokosh_consent.sql bunyip-api/migrations/20260730000010_feedback_request_metadata.sql bunyip-api/migrations/20260731000010_add_totp_last_used_step.sql bunyip-api/migrations/20260731000020_super_admin_and_rate_limit_configs.sql bunyip-api/migrations/20260802000010_allow_seed_entitlement_source.sql bunyip-api/migrations/20260804000010_densify_application_sort_order.sql bunyip-api/migrations/20260805000010_add_tier_config_pricing_enabled.sql bunyip-api/migrations/20260805000020_rename_subscription_to_membership.sql bunyip-api/migrations/20260805000030_drop_unused_lifetime_price_id.sql bunyip-api/migrations/20260812000010_add_tier_visibility.sql bunyip-api/migrations/20260812000020_fix_lets_chat_subdomain.sql bunyip-api/migrations/20260817000010_add_branding.sql bunyip-api/migrations/20260818000010_add_branding_assets.sql bunyip-api/migrations/20260818000020_create_support_tables.sql bunyip-api/migrations/20260819000010_add_email_config_imap.sql bunyip-api/migrations/20260826000010_add_mailer_suppressions.sql bunyip-api/migrations/20260831000010_add_tier_config_orgs_enabled.sql bunyip-api/migrations/20260919000010_fix_oauth_clients_grant_types_comment.sql bunyip-api/migrations/20260926000010_op_sessions_idle_deadline.sql bunyip-api/migrations/20260926000020_op_sessions_slide_hint.sql bunyip-api/migrations/20260926000030_refresh_tokens_op_session_link.sql bunyip-api/migrations/20260926000040_mokosh_apps_backchannel_logout.sql bunyip-api/migrations/20260930000010_feature_toggles.sql bunyip-api/migrations/20261007000010_totp_setup_token.sql bunyip-api/migrations/20261020000010_rate_limit_whitelist.sql bunyip-api/migrations/20261020000020_feedback_spam_reasons.sql bunyip-api/migrations/20261027000010_branding_newsletter_url.sql bunyip-api/migrations/20261028000010_create_mirzam_config.sql bunyip-api/migrations/20261028000020_mirzam_sync_last_error.sql bunyip-api/migrations/20261028000030_host_secrets.sql bunyip-api/migrations/20261029000010_host_config_allow_list.sql bunyip-api/migrations/20261114000010_op_sessions_idle_deadline_comment_fix.sql bunyip-api/migrations/20261120000010_create_organizations.sql bunyip-api/migrations/20261120000030_create_team_members.sql bunyip-api/migrations/20261120000040_add_application_coming_soon.sql bunyip-api/migrations/20261120000050_create_application_url_checks.sql"

# Committed migrations that predate the em-dash ban; check-em-dash comes from common.
em_dash_exempt := "bunyip-api/migrations/20260417000040_create_oidc_clients.sql bunyip-api/migrations/20260417000042_create_oidc_tokens.sql"

# SPEC-14.13.1, SPEC-14.14.6: 14-digit migration prefix
# bunyip stamps every migration with a 14-digit `yyyyMMddHHmmss` prefix
#. Pass the width to the shared `check-migration-versions` recipe
# so it also fails a shorter prefix, not just a duplicate.
migration_version_width := "14"

# SPEC-14.13.1, SPEC-14.39.3, SPEC-14.1.2: version lives at workspace.package
# The root manifest is virtual and the single version lives at
# [workspace.package] version, inherited by every member with
# `version.workspace = true`; release_manifest stays the root default.
release_layout := "virtual-workspace"

# The cspell version `check-spelling` runs.
cspell_version := "10.5.2"

import 'common/common.just'

# SPEC-14.13.3: must stay the first recipe
# List available recipes. Keep FIRST: just picks the default recipe by source order.
default:
    @just --list

# -- Checks ----------------------------------------------------------------------

# SPEC-14.14.1: umbrella gate, order matters
# Umbrella check: build + clippy + fmt + docker builder stage.
[group: 'checks']
check: check-justfile check-migrations check-migration-immutability check-workflows check-workflow-shell check-serde-compat check-runners check-security check-stripe-env check-key-env check-env-parity check-compose-env-parity check-argon2-offload check-no-bash check-scrollbars check-css-current check-ui-copy check-price-literals check-brand-literals check-domain-literals check-theme-colors check-em-dash check-doc-surface check-config-docs check-claude-md check-cache-mounts check-cache-keys check-publish-triggers check-develop-model check-dependency-audit check-build check-clippy check-fmt check-docker

# SPEC-14.14.6: alias of the shared recipe
# Gate migration version numbers: unique + uniform width. Delegates
# to the shared `check-migration-versions` recipe; the old
# "strictly increasing" rule is subsumed because a pinned 14-digit width makes
# filename order equal numeric order, so uniqueness is the only remaining way
# to fail.
[group: 'checks']
check-migrations: check-migration-versions

# Gate that this justfile's `secrets_kingfisher_skip_regex` and
# `.forgejo/workflows/check.yml`'s `kingfisher_skip_regex` stay in sync.
# The two are hand-copied today; a local scan running on a different regex
# than CI is exactly the drift mode the fixture rename landing alongside
# this guard was meant to make permanent.
[group: 'checks']
check-secrets-skip-regex-drift:
    ./scripts/check-secrets-skip-regex-drift.nu

# SPEC-14.14.3: negative fixture must fail first
# Gate the secret scope of pull_request-triggered workflows.
[group: 'checks']
check-workflows:
    ! ./scripts/check-workflow-secrets.nu scripts/fixtures/workflow-secrets-bad 2>/dev/null
    ./scripts/check-workflow-secrets.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate that every workflow step runs under Nushell: each job declares the
# Nushell shell under `defaults.run` and no step opts out.
[group: 'checks']
check-workflow-shell:
    ./scripts/check-workflow-shell.nu --self-test
    ./scripts/check-workflow-shell.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate that every field of a Deserialize response struct in
# bunyip-web/src/api/types.rs defaults unless it is declared essential, so a
# field renamed or added by a newer bunyip-api degrades instead of breaking
# the decode.
[group: 'checks']
check-serde-compat:
    ./scripts/check-serde-compat.nu --self-test
    ./scripts/check-serde-compat.nu

# SPEC-14.14.4: a non-zero exit fails the recipe
# Gate the runner labels: the native cargo job stays on the HEAVY label, every
# label carries its reason, no workflow installs at run time what the image
# provides (C toolchain; browser system libraries).
[group: 'checks']
check-runners:
    ./scripts/check-runner-labels.nu

# SPEC-14.14.4: a non-zero exit fails the recipe
# Gate the security shapes the audit sweep removed (transport-derived
# cookie Secure, rev-pinned dunite, no signup enumeration oracle, digest-pinned
# base images). Grep-only, so it runs without a toolchain.
[group: 'checks']
check-security:
    ./scripts/check-security-invariants.nu

# SPEC-14.14.4: a non-zero exit fails the recipe
# Gate that Stripe config stays DB-only: no STRIPE_* env surface outside the
# e2e harness.
[group: 'checks']
check-stripe-env:
    ./scripts/check-no-stripe-env.nu

# SPEC-14.14.4: a non-zero exit fails the recipe
# Gate the retired env names: the per-consumer encryption keys and
# the dead BUNYIP_OIDC_* relying-party variables.
[group: 'checks']
check-key-env:
    ./scripts/check-no-retired-env.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate that every env var bunyip-web/src/config.rs reads has a .env.example
# entry, so a deployer can discover it exists.
[group: 'checks']
check-env-parity:
    ./scripts/check-env-parity.nu --self-test
    ./scripts/check-env-parity.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate that every compose file running bunyip-api sets APP_URL and
# BUNYIP_WEB_ORIGIN explicitly, instead of silently falling back to
# CORS_ORIGIN's first entry.
[group: 'checks']
check-compose-env-parity:
    ./scripts/check-compose-env-parity.nu --self-test
    ./scripts/check-compose-env-parity.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate that Argon2 never runs on an actix worker: every hash and verify goes
# through services::argon2_offload.
[group: 'checks']
check-argon2-offload:
    ./scripts/check-argon2-offload.nu --self-test
    ./scripts/check-argon2-offload.nu

# SPEC-14.14.4: a non-zero exit fails the recipe
# Gate that scripts/ stays Nushell: no .sh file and no POSIX-shell shebang
[group: 'checks']
check-no-bash:
    ./scripts/check-no-bash.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate the auto-hiding scrollbar contract in the authored and built CSS plus the
# app.js idle hold (superseding the earlier always-visible rule).
[group: 'checks']
check-scrollbars:
    ./scripts/check-scrollbars.nu --self-test
    ./scripts/check-scrollbars.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate the committed Tailwind output: it must equal a fresh `bun run build:css`,
# and every crates/*/src directory that emits markup must be named by an
# `@source` line in bunyip-web/input.css.
[group: 'checks']
check-css-current:
    ./scripts/check-css-current.nu --self-test
    RUST_BUILDER_IMAGE={{ builder_image }} ./scripts/check-css-current.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate user-facing copy: no three-dot ellipsis, no emoticon and no internal
# issue key in any string literal under bunyip-web/src.
[group: 'checks']
check-ui-copy:
    ./scripts/check-ui-copy.nu --self-test
    ./scripts/check-ui-copy.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate prices and deadlines: no price per period and no fixed day count in any
# string literal under bunyip-web/src.
[group: 'checks']
check-price-literals:
    ./scripts/check-price-literals.nu --self-test
    ./scripts/check-price-literals.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate that no product name is compiled into bunyip-web: the brand is an
# admin-managed database record, not a literal.
[group: 'checks']
check-brand-literals:
    ./scripts/check-brand-literals.nu --self-test
    ./scripts/check-brand-literals.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate hard-coded hostnames in new migrations: configuration-driven seeding
# is the intended pattern. The six migrations
# already carrying hostnames on main are allowlisted by filename because
# forbids editing their bytes.
[group: 'checks']
check-domain-literals:
    ./scripts/check-domain-literals.nu --self-test
    ./scripts/check-domain-literals.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate the theme tokens: no unmapped stock Tailwind scale in the client-side
# scripts and no colour literal in the framework shell.
[group: 'checks']
check-theme-colors:
    ./scripts/check-theme-colors.nu --self-test
    ./scripts/check-theme-colors.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate that ENV_INVENTORY, SYSTEM_LEVEL_ENV_KEYS and GovernedSecret::ALL each
# name the same set of variables as their table in docs/configuration.md
# (absorbing the system-level-only check-system-level-keys.nu).
[group: 'checks']
check-doc-surface:
    ./scripts/check-doc-surface.nu --self-test
    ./scripts/check-doc-surface.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate that docs/configuration.md's "Recently added" and "All variables"
# sections match the per-variable facts in crates/bunyip-domain/config/variables.toml.
[group: 'checks']
check-config-docs:
    nu scripts/config-docs.nu self-test
    nu scripts/config-docs.nu check

# Regenerate the two generated sections in docs/configuration.md.
[group: 'checks']
config-docs:
    nu scripts/config-docs.nu generate

# Report the configuration changes an operator running <version> faces today.
[group: 'checks']
config-since version:
    nu scripts/config-docs.nu since {{ version }}

# Emit the configuration-changes block for a release's notes.
[group: 'checks']
config-release-notes version:
    nu scripts/config-docs.nu release-notes {{ version }}

# SPEC-14.14.2: self-test runs before the real gate
# Gate CLAUDE.md as an index: at most 20,000 bytes, no unfenced line over 400
# characters, and every docs/ link and anchor resolves.
[group: 'checks']
check-claude-md:
    ./scripts/check-claude-md.nu --self-test
    ./scripts/check-claude-md.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate the buildkit cargo cache mounts: every `type=cache` mount carries a
# per-image `id=` and `sharing=locked`, so concurrent builds cannot unpack
# crates into one registry directory.
[group: 'checks']
check-cache-mounts:
    ./scripts/check-cache-mount-sharing.nu --self-test
    ./scripts/check-cache-mount-sharing.nu

# SPEC-14.14.2: self-test runs before the real gate
# A RUN's buildkit cache key includes its exec env, so a per-build ENV above the
# cargo-chef cook makes that layer uncacheable forever.
[group: 'checks']
check-cache-keys:
    ./scripts/check-build-cache-keys.nu --self-test
    ./scripts/check-build-cache-keys.nu

# SPEC-14.14.2: self-test runs before the real gate
# Both publish workflows must fire on the same pushes, and the e2e deploy gate
# must replay the same filter, so the two :latest tags stay a pair.
[group: 'checks']
check-publish-triggers:
    ./scripts/check-publish-triggers.nu --self-test
    ./scripts/check-publish-triggers.nu

# SPEC-3.40.11, SPEC-14.14.2: self-test runs before the real gate
# Gate the develop branch flow shape: PR vs push split and job conditions in
# check.yml, workflow names, the image publishers' mode table and the
# main-only push triggers of the e2e and publish-docs workflows.
[group: 'checks']
check-develop-model:
    ./scripts/check-develop-model.nu --self-test
    ./scripts/check-develop-model.nu

# SPEC-14.14.2: self-test runs before the real gate
# Gate Cargo.lock against the RustSec advisory database: an uncovered
# vulnerability fails, a warning is reported only, and an EXCEPTIONS row
# suppresses one advisory until its dated review.
[group: 'checks']
check-dependency-audit:
    ./scripts/check-dependency-audit.nu --self-test
    ./scripts/check-dependency-audit.nu

# SPEC-14.14.5: exact command is part of the contract
# Build every target in the workspace.
[group: 'checks']
check-build:
    cargo build --workspace --all-targets

# SPEC-14.14.5: exact command is part of the contract
# Clippy across the workspace with warnings denied.
[group: 'checks']
check-clippy:
    cargo clippy --workspace --all-targets -- -D warnings

# SPEC-14.14.5: exact command is part of the contract
# Formatting check.
[group: 'checks']
check-fmt:
    cargo fmt --all --check

# SPEC-14.14.5: exact command is part of the contract
# Build the api image's builder stage only - catches Docker-build drift cheaply.
[group: 'checks']
check-docker:
    docker build --file bunyip-api/oci-build/Dockerfile --target builder --output type=cacheonly --provenance=false .

# SPEC-14.15.1, SPEC-14.2.2: cache volume outside the bind mount; builder tag tracks the pin
# Run fmt + clippy + workspace tests (--all-targets: unit, integration, and
# doc tests) inside the pinned rust-builder image.
# For dev boxes with no local Rust toolchain; named volumes keep repeat runs incremental.
# The build cache is mounted OUTSIDE /work and reached through CARGO_TARGET_DIR
# (what common's pre-commit-docker does): a volume nested under the bind mount
# makes Docker create the missing mountpoint on the host as root, which then
# fails check-tree-ownership.
[group: 'checks']
check-container:
    docker run --rm \
        -v {{ justfile_directory() }}:/work \
        -v dunite-check-cargo-registry:/usr/local/cargo/registry \
        -v bunyip-check-target:/cargo-target \
        -w /work \
        -e CARGO_TARGET_DIR=/cargo-target \
        -e SQLX_OFFLINE=true \
        {{ builder_image }} \
        bash -c "cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --all-targets"

# SPEC-14.15.2: exact cargo command
# Type-check the workspace.
[group: 'checks']
typecheck:
    cargo check --workspace

# SPEC-14.15.2: exact cargo command
# Lint the workspace (clippy).
[group: 'checks']
lint:
    cargo clippy --workspace --all-targets -- -D warnings

# SPEC-14.15.2: exact cargo command
# Format the workspace.
[group: 'checks']
fmt:
    cargo fmt --all

# SPEC-14.15.2: exact cargo command
# Run unit tests. --all-targets (not --lib) so binary-crate tests run too:
# bunyip-web is bin-only and `--lib` skips its whole suite.
[group: 'checks']
test:
    cargo test --workspace --all-targets

# SPEC-14.16.1: compose interpolates exactly these names
# docker compose reads HOST_UID/HOST_GID for the `user:` mapping + dev-image
# build args on shared dev hosts (where the developer's uid is not 1000). These
# MUST be named HOST_UID/HOST_GID - compose.dev.yml interpolates exactly those,
# and a fallback to 1000 makes the container unable to read the bind-mounted,
# host-owned (0700) repo, crash-looping with "can't cd to /app/bunyip-web".
export HOST_UID := `id -u`
export HOST_GID := `id -g`
# bunyip-oidc holds the workspace's only compile-time sqlx::query! macros;
# resolve them against the committed .sqlx cache so local cargo commands need no
# database.
export SQLX_OFFLINE := "true"
# SPEC-14.16.2: per-worktree target volume
# isolate `/app/target` per git worktree so two worktrees building
# at once do not corrupt each other's incremental state. The main checkout
# (`.git/` is a directory) keeps the plain volume name so its warm cache
# survives; linked worktrees (`.git` is a file) get a `-<hash>` suffix derived
# from the worktree's absolute path. Registry and git caches stay shared.
export WORKTREE_SUFFIX := `if [ -d .git ]; then echo ""; else printf -- "-%s" "$(git rev-parse --show-toplevel | sha1sum | cut -c1-7)"; fi`

# SPEC-14.16.3: dev stack compose command
compose := "docker compose -f compose.dev.yml "
compose_sso := "docker compose -f compose.dev.yml -f compose.dev-sso.yml "

# -- Development --------------------------------------------------------------

# SPEC-14.17.1, SPEC-14.17.2, SPEC-14.17.3: generates .env; both keys must be active in the example
# Create .env from the example if missing, generating the dev secrets that would
# otherwise be empty (the encryption keys must be 32-byte hex or the api panics
# at startup). Existing .env is left untouched.
[private]
ensure-env:
    #!/usr/bin/env nu
    # compose.dev.yml declares the per-developer private network as
    # `external: true`, so compose will NOT create it. Ensure it exists
    # (idempotent: inspect returns 0 when present, otherwise create).
    let user_name = (^whoami | str trim)
    let net = $"dev-bunyip-private-($user_name)"
    if (do { ^docker network inspect $net } | complete | get exit_code) != 0 {
        ^docker network create $net out> /dev/null
    }
    if (".env" | path exists) { return }
    print "Creating .env with generated dev credentials..."
    open .env.example
    | lines
    | where $it !~ '^#'
    | where ($it | is-not-empty)
    | parse '{name}={value}'
    | transpose --header-row --as-record
    | update APP_ENCRYPTION_KEY (random binary 32 | encode hex --lower)
    | update JWT_SECRET (random binary 32 | encode hex --lower)
    | items {|name, value| $"($name)=($value)" }
    | str join "\n"
    | $"($in)\n"
    | save .env
    print "Wrote .env (generated APP_ENCRYPTION_KEY, JWT_SECRET)."

# SPEC-14.18.1, SPEC-14.18.2: idempotent dev signing key
# Generate the dev OIDC signing keypair (Ed25519, kid dev-2026) into ./secrets/oidc
# if missing. bunyip-api IS the OIDC issuer and loads these at startup
# (OIDC_JWT_PRIVATE_KEY_PATH); without them it fails to boot. ./secrets/oidc is
# mounted into the api container at /run/secrets/oidc (see compose.dev.yml) and
# is created host-owned by ensure-bind-sources, which also repairs an empty
# root-owned one. The keypair is gitignored; this just makes a fresh clone
# bootable without manual openssl steps. Pre- layouts kept the keys at
# ./secrets/ directly; they are migrated into the subdir automatically.
[private]
ensure-oidc-keys: ensure-bind-sources
    #!/usr/bin/env nu
    # Migrate the old flat layout (secrets/dev-2026.pem) into secrets/oidc/.
    ["dev-2026.pem", "dev-2026.pub.pem"] | each {|f|
        if (($"secrets/($f)" | path exists) and not ($"secrets/oidc/($f)" | path exists)) {
            mv $"secrets/($f)" $"secrets/oidc/($f)"
            print $"Migrated secrets/($f) -> secrets/oidc/($f)"
        }
    } | ignore
    if (("secrets/oidc/dev-2026.pem" | path exists) and ("secrets/oidc/dev-2026.pub.pem" | path exists)) { return }
    ^openssl genpkey --algorithm ed25519 --out secrets/oidc/dev-2026.pem
    ^openssl pkey --in secrets/oidc/dev-2026.pem --pubout --out secrets/oidc/dev-2026.pub.pem
    print "Generated secrets/oidc/dev-2026.pem (Ed25519 OIDC signing key, kid dev-2026)."

# SPEC-14.18.3: wraps the production secrets creator
# Create/migrate the production secret files under ./secrets.
# Idempotent wrapper around scripts/init-secrets.nu; see compose.yml quick start.
[group: 'dev']
init-secrets:
    ./scripts/init-secrets.nu

# SPEC-14.19.1: foreground dev stack
# Start the full dev stack (postgres + api + web) in the foreground.
[group: 'dev']
dev: ensure-env ensure-oidc-keys
    {{ compose }}up --build

# SPEC-14.19.1: detached dev stack
# Start the full dev stack detached.
[group: 'dev']
dev-detach: ensure-env ensure-oidc-keys
    {{ compose }}up --build --detach
    @echo ""
    @echo "  web (frontend): http://localhost:4400"
    @echo "  api (backend):  http://localhost:4401"

# SPEC-14.19.2, SPEC-14.17.1: network must exist before compose up
# Start the Traefik-routed stack on *.dev.example.net (detached, for SSO/remote testing).
[group: 'dev']
dev-sso: ensure-env ensure-oidc-keys
    #!/usr/bin/env nu
    let user_name = (^whoami | str trim)
    # compose.dev.yml declares the per-developer private network as
    # `external: true`, so compose will NOT create it. Ensure it exists
    # (idempotent: inspect returns 0 when present, otherwise create).
    let net = $"dev-bunyip-private-($user_name)"
    if (do { ^docker network inspect $net } | complete | get exit_code) != 0 {
        ^docker network create $net out> /dev/null
    }
    {{ compose_sso }}up --build --detach
    let domain = (open --raw .env | lines | parse "DEV_SSO_DOMAIN={value}" | get value | str join | str trim)
    if ($domain | is-empty) {
        print "FAIL: set DEV_SSO_DOMAIN in .env"
        exit 1
    }
    print ""
    print $"  bunyip hub:   https://($user_name)-bunyip.($domain)"
    print $"  OCI registry: https://($user_name)-bunyip-registry.($domain)  \(when OCI_REGISTRY_ENABLED=true in .env)"

# SPEC-14.20.1, SPEC-14.20.2: idempotent upsert of the dev SPA client
# Register the per-developer mokosh SPA OIDC client in bunyip-api.
# The committed seed migration registers the static staging hosts; dev hosts
# carry ${USER} in their redirect URIs and cannot live in a migration, so this
# recipe upserts it against the running dev DB. Idempotent (ON CONFLICT DO
# UPDATE keeps the redirect URIs current if your username or hosts change).
# Run after `just dev-sso`. bunyip needs no client_id of its own (it reads no
# client_id/redirect/scopes vars), so no bunyip-web row is registered; paste
# the printed SPA client_id into mokosh-apps/.env.
[group: 'dev']
register-dev-clients:
    #!/usr/bin/env nu
    let user_name = (^whoami | str trim)
    let pg = $"dev-bunyip-postgres-($user_name)"
    let domain = (open --raw .env | lines | parse "DEV_SSO_DOMAIN={value}" | get value | str join | str trim)
    if ($domain | is-empty) {
        print "FAIL: set DEV_SSO_DOMAIN in .env"
        exit 1
    }
    let spa_id = "b0000000-0000-4000-8000-0000000000d2"
    let spa_redirect = $"https://($user_name)-mokosh.($domain)/auth/callback"
    let spa_origin = $"https://($user_name)-mokosh.($domain)"
    let spa_aud = $"https://($user_name)-mokosh-api.($domain)"
    if (do { ^docker inspect $pg } | complete | get exit_code) != 0 {
        print $"FAIL: ($pg) is not running. Run `just dev-sso` first."
        exit 1
    }
    let sql = $"
        INSERT INTO oauth_clients \(
            client_id, client_type, name,
            redirect_uris, post_logout_redirect_uris,
            allowed_scopes, allowed_grant_types,
            token_endpoint_auth_method, require_pkce,
            audience, access_token_ttl_seconds
        \) VALUES
        \('($spa_id)', 'public', 'mokosh-apps-dev',
          ARRAY['($spa_redirect)'], ARRAY['($spa_origin)'],
          ARRAY['openid','email','profile','offline_access'], ARRAY['authorization_code','refresh_token'],
          'none', TRUE, '($spa_aud)', 600\)
        ON CONFLICT \(client_id\) DO UPDATE
            SET redirect_uris = EXCLUDED.redirect_uris,
                post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris,
                allowed_scopes = EXCLUDED.allowed_scopes,
                audience = EXCLUDED.audience;"
    ^docker exec $pg psql --username bunyip --dbname bunyip --quiet --command $sql
    print ""
    print $"  SPA  \(MOKOSH_OIDC_CLIENT_ID in mokosh-apps/.env\):   ($spa_id)"

# SPEC-14.19.3: stop dev stack
# Stop the dev stack.
[group: 'dev']
dev-stop: ensure-env
    {{ compose }}down

# SPEC-14.19.3: stop SSO stack and orphans
# Stop the Traefik-routed stack.
[group: 'dev']
dev-stop-sso: ensure-env
    {{ compose_sso }}down --remove-orphans

# SPEC-14.21.1, SPEC-14.21.2, SPEC-14.21.3, SPEC-14.21.4: stops at the first failing check
# Automated OCI registry verification against the running dev stack.
# Prerequisites: `just dev-detach` already up with the distribution proxy enabled
# in .env (FORGEJO_BASE_URL, FORGEJO_API_TOKEN, OCI_REGISTRY_ENABLED=true) and a
# published image to pull. Runs the docker login/pull matrix from
# docs/oci-registry-verification.md and exits non-zero on the first failure.
[group: 'dev']
verify-oci slug="bunyip-api" owner="psa-systems-private" image="bunyip-api" tag="v0.1.1":
    #!/usr/bin/env nu
    let user_name = (^whoami | str trim)
    let api_container = $"dev-bunyip-api-($user_name)"
    let pg_container = $"dev-bunyip-postgres-($user_name)"

    # Pull connection details out of .env (never printed).
    let env_vars = (
        open .env | lines
        | where $it !~ '^#'
        | where ($it | is-not-empty)
        | parse '{name}={value}'
        | transpose --header-row --as-record
    )
    # a missing BUNYIP_OCI_PORT used to silently default to
    # "18081", hiding a mis-rendered .env from the operator. Fail fast with
    # the actual cause so the verification does not pretend to pass against
    # whatever is on 18081.
    let port = (
        try { $env_vars | get BUNYIP_OCI_PORT } catch {
            print "FAIL: BUNYIP_OCI_PORT missing from .env (OCI registry verification cannot guess a port)"
            exit 1
        }
    )
    let registry = $"localhost:($port)"
    let admin = (
        try { $env_vars | get SETUP_DEFAULT_ADMIN } catch {
            print "FAIL: SETUP_DEFAULT_ADMIN missing from .env (needed for docker login)"
            exit 1
        }
    )
    let admin_email = ($admin | split row ':' | first)
    let admin_pass = ($admin | split row ':' | skip 1 | str join ':')

    print $"== OCI registry verification against ($registry) =="

    # Stack must be up.
    if (do { ^docker inspect $api_container } | complete | get exit_code) != 0 {
        print $"FAIL: ($api_container) is not running. Run `just dev-detach` first."
        exit 1
    }

    # Seed (or repoint) the application row the registry serves.
    ^docker exec $pg_container psql --username bunyip --dbname bunyip --quiet --command $"
        INSERT INTO applications \(name, slug, display_name, container_name, oci_image_owner, oci_image_name, pinned_image_tag\)
        VALUES \('{{ slug }}', '{{ slug }}', '{{ slug }}', 'unused', '{{ owner }}', '{{ image }}', '{{ tag }}'\)
        ON CONFLICT \(slug\) DO UPDATE
            SET oci_image_owner = '{{ owner }}', oci_image_name = '{{ image }}', pinned_image_tag = '{{ tag }}';"
    print "seeded application row"

    # 1. Unauthenticated probe must 401 with a WWW-Authenticate challenge.
    let probe = (^curl --silent --include $"http://($registry)/v2/" | str join "\n")
    if not ($probe | str contains "401") { print "FAIL: GET /v2/ did not return 401"; exit 1 }
    if not ($probe | str downcase | str contains "www-authenticate") {
        print "FAIL: 401 response is missing the WWW-Authenticate challenge"; exit 1
    }
    print "PASS: /v2/ auth challenge"

    # 2. docker login with the admin member credentials.
    $admin_pass | ^docker login $registry --username $admin_email --password-stdin
    print "PASS: docker login"

    # 3. Entitled pull of the pinned tag.
    ^docker pull $"($registry)/{{ slug }}:{{ tag }}"
    print "PASS: entitled pull (pinned tag)"

    # 4. A non-pinned tag must be refused.
    let wrong = (do { ^docker pull $"($registry)/{{ slug }}:not-the-pinned-tag" } | complete)
    if $wrong.exit_code == 0 { print "FAIL: pull of a non-pinned tag succeeded"; exit 1 }
    print "PASS: pinned-tag enforcement"

    # 5. Second pull exercises the blob cache (rows touched, no re-fetch).
    ^docker rmi $"($registry)/{{ slug }}:{{ tag }}" out> /dev/null
    ^docker pull $"($registry)/{{ slug }}:{{ tag }}" out> /dev/null
    print "PASS: second pull (blob cache)"

    # Cleanup: remove the test image and registry credentials.
    ^docker rmi $"($registry)/{{ slug }}:{{ tag }}" out> /dev/null
    ^docker logout $registry out> /dev/null
    print ""
    print "== All OCI verification checks passed =="

# SPEC-14.19.4: exact service targeted
# Tail all logs.
[group: 'dev']
dev-logs: ensure-env
    {{ compose }}logs --follow

# SPEC-14.19.4: exact service targeted
# Tail api logs only.
[group: 'dev']
logs-api: ensure-env
    {{ compose }}logs --follow api

# SPEC-14.19.4: exact service targeted
# Tail web logs only.
[group: 'dev']
logs-web: ensure-env
    {{ compose }}logs --follow web

# SPEC-14.19.4: exact service targeted
# PostgreSQL shell.
[group: 'dev']
db-shell: ensure-env
    {{ compose }}exec postgres psql --username bunyip --dbname bunyip

# -- Local (cargo, no Docker) ---------------------------------------------------

# SPEC-14.15.3: exact cargo command
# Run the api backend locally.
[group: 'local']
run:
    cargo run -p bunyip-api

# SPEC-14.15.3: exact cargo command
# Run the web frontend locally (from the crate dir so ServeDir("assets") resolves).
[group: 'local']
run-web:
    cd bunyip-web && cargo run -p bunyip-web

# SPEC-14.15.3: exact cargo command
# Build the whole workspace.
[group: 'local']
build:
    cargo build --workspace

# -- Database --------------------------------------------------------------------

# SPEC-14.19.5: runs where the contract says
# Run pending migrations (also applied automatically on api startup).
[group: 'database']
migrate: ensure-env
    {{ compose }}exec api cargo sqlx migrate run --source bunyip-api/migrations

# SPEC-14.19.5: runs where the contract says
# Revert the last applied migration.
[group: 'database']
migrate-revert: ensure-env
    {{ compose }}exec api cargo sqlx migrate revert --source bunyip-api/migrations

# SPEC-14.19.5: runs where the contract says
# Seed the E2E test accounts (e2e-user@dev.example.net, e2e-admin@dev.example.net).
# Idempotent; runs inside the api container against the dev database. Requires
# BUNYIP_E2E_BOOTSTRAP_ALLOW=true and BUNYIP_E2E_TEST_USER_PASSWORD in the
# container env. Pass flags through, e.g. `just e2e-bootstrap --dry-run` or
# `just e2e-bootstrap --cleanup`.
[group: 'database']
e2e-bootstrap *args: ensure-env
    {{ compose }}exec api cargo run --bin bunyip-e2e-bootstrap -- {{ args }}

# SPEC-14.19.5: runs where the contract says
# Run the Playwright E2E suite on the HOST against a deployed bunyip instance
# (NOT in a container). Requires e2e/.env filled from e2e/.env.example; runs
# against E2E_BASE_URL. Pass flags through, e.g. `just e2e --headed` or
# `just e2e tests/auth`.
[group: 'database']
e2e *args:
    cd e2e && npx playwright test {{ args }}

# -- Images ----------------------------------------------------------------------

# SPEC-14.22.1: both images
# Build both production images.
[group: 'images']
build-docker: build-api-image build-web-image

# SPEC-14.22.2: repo-root context, stamped build args, optional token
# Build the production api image (dunite is anonymous; DUNITE_GIT_TOKEN optional).
[group: 'images']
build-api-image tag="latest":
    docker build \
        --file bunyip-api/oci-build/Dockerfile \
        --secret id=dunite_token,env=DUNITE_GIT_TOKEN \
        --build-arg GIT_COMMIT="$(git rev-parse --short HEAD)" \
        --build-arg GIT_TAG="$(git describe --tags --always --dirty)" \
        --tag bunyip-api:{{ tag }} \
        .

# SPEC-14.22.2: repo-root context, stamped build args
# Build the production web image (context = repo root).
[group: 'images']
build-web-image tag="latest":
    docker build \
        --file bunyip-web/oci-build/Dockerfile \
        --build-arg GIT_COMMIT="$(git rev-parse --short HEAD)" \
        --build-arg GIT_TAG="$(git describe --tags --always --dirty)" \
        --tag bunyip-web:{{ tag }} \
        .

# SPEC-14.22.3: export stage writes the static binary
# Export the api static binary to ./dist via the Dockerfile's `export` stage.
[group: 'images']
build-docker-export:
    docker buildx build \
        --file bunyip-api/oci-build/Dockerfile \
        --secret id=dunite_token,env=DUNITE_GIT_TOKEN \
        --build-arg GIT_COMMIT="$(git rev-parse --short HEAD)" \
        --build-arg GIT_TAG="$(git describe --tags --always --dirty)" \
        --target export \
        --output type=local,dest=dist \
        .

# -- Cleanup ------------------------------------------------------------------

# SPEC-14.23.1: scoped to this repo, never host-global
# Tear down this repo's dev footprint: stop the compose.dev.yml stack (drops the default network and orphans), remove this repo's per-developer named volumes (postgres data, cargo-target, web node_modules, download/oci caches) plus the bunyip-specific check-container target cache, delete local build artifacts (target/, bunyip-web/node_modules/), and remove the generated dev .env (ensure-env recreates it). Scoped to this repo; safe on a shared host (no host-global prune; shared dunite registry cache left intact).
[group: 'cleanup']
dev-clean:
    #!/usr/bin/env nu
    {{ compose }}down --remove-orphans
    let suffix = $env.USER
    # match every per-worktree cargo-target volume for this user,
    # not just the one for the current checkout, so a tear-down from any
    # worktree (including the main one) prunes the full set.
    let existing = docker volume ls --quiet | lines
    let cargo_target_pattern = $"dev-bunyip-cargo-target-($suffix)"
    let cargo_target_vols = $existing | where {|v|
        $v == $cargo_target_pattern or ($v | str starts-with $"($cargo_target_pattern)-")
    }
    let vols = ([
        $"dev-bunyip-postgres-($suffix)"
        $"dev-bunyip-web-node-modules-($suffix)"
        $"dev-bunyip-download-cache-($suffix)"
        $"dev-bunyip-oci-cache-($suffix)"
        "bunyip-check-target"
    ] | append $cargo_target_vols)
    for vol in $vols {
        if $vol in $existing {
            docker volume rm $vol
        }
    }
    let paths = [target bunyip-web/node_modules .env]
    for p in $paths {
        if ($p | path exists) {
            rm --recursive $p
            print $"removed ($p)"
        }
    }
    print "dev-clean: done"

# SPEC-14.23.2: also drops images and buildx cache
# Everything dev-clean does, plus remove the Docker images this repo builds and prune its buildx cache. Run for a from-scratch rebuild.
[group: 'cleanup']
dev-clean-all: dev-clean
    #!/usr/bin/env nu
    let images = [
        "bunyip-api:latest"
        "bunyip-web:latest"
    ]
    for img in $images {
        let present = (do { ^docker image inspect $img } | complete).exit_code == 0
        if $present {
            docker image rm $img
        }
    }
    # `docker buildx prune` has no --yes equivalent, only
    # --force. The recipe is explicit-destructive by name ("dev-clean-all"
    # is the from-scratch rebuild path), so pass --force to skip the TTY
    # prompt the recipe cannot answer. The surrounding image rm + volume
    # rm are intentionally not forced, so any unexpected failure there
    # still surfaces.
    docker buildx prune --force
    print "dev-clean-all: done"

# Aggregate sweep recipe set. Mirrors the documented
# aggregate/psa-sweep-YYYYMMDD workflow: branch off the default, merge each
# bundled PR's head, resolve conflicts by hand, push, open the aggregate PR.
# `aggregate_gate` is the per-repo final check. For bunyip the recurring
# conflict is bunyip-web/assets/styles.css + Tailwind rebuild, so the gate
# is check-css-current; the user still has to run `just build-css` before
# finish when a merge touched the sources.
aggregate_base := "develop"
aggregate_gate := "check-css-current"

# Idempotent: switches to the branch when it already exists locally. Refuses
# to run if the working tree is dirty.
# Create or resume today's aggregate branch off origin/<aggregate_base>.
[group: 'sweep']
psa-sweep-start:
    #!/usr/bin/env nu
    if (git status --porcelain | str trim) != "" {
        print --stderr "working tree is dirty; commit or stash before starting an aggregate"
        exit 1
    }
    let base = "{{aggregate_base}}"
    let today = (date now | format date '%Y%m%d')
    let branch = $"aggregate/psa-sweep-($today)"
    git fetch origin --prune
    let exists = (do { ^git show-ref --verify --quiet $"refs/heads/($branch)" } | complete | get exit_code) == 0
    if $exists {
        git switch $branch
    } else {
        git switch -c $branch $"origin/($base)"
    }
    print $"aggregate branch ready: ($branch) \(off origin/($base)\)"

# On conflict, leaves the merge in progress so the user can resolve by hand;
# the known conflict patterns are documented in the body of the most recent
# aggregate PR (styles.css take-ours + rebuild, audit.rs enum keep-both).
# Merge a bundled PR's head branch into the current aggregate.
[group: 'sweep']
psa-sweep-merge PR:
    #!/usr/bin/env nu
    let pr = "{{PR}}"
    let view = (do { ^fj --host dev.a8n.run pr view $pr --json } | complete)
    if $view.exit_code != 0 {
        print --stderr $"fj pr view ($pr) failed: ($view.stderr)"
        exit 1
    }
    let head = ($view.stdout | from json | get head_ref)
    git fetch origin $"($head):refs/remotes/origin/($head)"
    let branch = (git branch --show-current)
    let subject = $"Merge ($head) \(aggregate ($branch | str replace 'aggregate/psa-sweep-' ''))"
    let m = (do { ^git merge --no-ff --no-edit -m $subject $"origin/($head)" } | complete)
    if $m.exit_code != 0 {
        print --stderr $"conflict merging #($pr) \(($head)\). Resolve by hand, then run `git commit` and continue with the next PR or `just psa-sweep-finish`."
        print --stderr "Known conflict patterns are documented in the body of the most recent aggregate PR."
        exit 1
    }
    print $"merged #($pr) \(($head)\)"

# BUNDLED and SKIPPED are comma-separated PR numbers. The body goes through
# --body-file so long lines are not re-wrapped.
# Run the per-repo gate, push the aggregate branch, and open the aggregate PR.
[group: 'sweep']
psa-sweep-finish BUNDLED SKIPPED="":
    #!/usr/bin/env nu
    let branch = (git branch --show-current)
    if not ($branch | str starts-with "aggregate/psa-sweep-") {
        print --stderr $"not on an aggregate branch \(currently ($branch)\)"
        exit 1
    }
    just {{aggregate_gate}}
    let bundled = ("{{BUNDLED}}" | split row "," | each { |n| $n | str trim } | where { |n| $n != "" })
    let skipped = ("{{SKIPPED}}" | split row "," | each { |n| $n | str trim } | where { |n| $n != "" })
    if ($bundled | is-empty) {
        print --stderr "psa-sweep-finish needs at least one PR number in BUNDLED"
        exit 1
    }
    git push --set-upstream origin $branch
    let date = ($branch | str replace 'aggregate/psa-sweep-' '')
    let bundled_lines = ($bundled | each { |n| $"- #($n)" } | str join (char newline))
    let skipped_section = if ($skipped | is-empty) { "" } else {
        let lines = ($skipped | each { |n| $"- #($n)" } | str join (char newline))
        $"(char newline)(char newline)## Skipped PRs(char newline)(char newline)($lines)"
    }
    let count = ($bundled | length)
    let body = $"## Summary(char newline)(char newline)Aggregate PR bundling ($count) {{app}} PRs so they land into {{aggregate_base}} as one merge.(char newline)(char newline)## Bundled PRs(char newline)(char newline)($bundled_lines)($skipped_section)(char newline)(char newline)## Verification(char newline)(char newline)`just {{aggregate_gate}}` passes on the aggregate. Individual PR CI already proved each piece green on its own; the aggregate's own CI validates the combination.(char newline)(char newline)🤖 Generated with [Claude Code](https://claude.com/claude-code)(char newline)"
    let body_file = (mktemp --tmpdir --suffix .md | str trim)
    $body | save --force $body_file
    let title = $"chore: {{app}} aggregate ($date) \(($count) PRs\)"
    fj --host dev.a8n.run pr create $title --body-file $body_file
    print $"aggregate PR opened for ($branch)"
