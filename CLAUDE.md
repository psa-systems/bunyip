# CLAUDE.md

Guidance for AI agents working in this repository.

## What this is

bunyip is the PSA Systems SaaS platform: a Cargo **workspace** with two server
apps plus the domain it owns.

```
bunyip/
├── bunyip-web/             bunyip-web - Axum SSR frontend (Maud + htmx). The browser-facing BFF.
├── bunyip-api/             bunyip-api - actix-web backend binary (wiring + main.rs + migrations).
└── crates/
    ├── bunyip-domain         models, repositories, business services, app Config, email templates.
    ├── bunyip-oci          OCI registry vertical.        (depends on bunyip-domain)
    ├── bunyip-oidc         OIDC / OAuth 2.1 vertical.    (depends on bunyip-domain)
    └── web-kit             branding-free SSR building blocks (Maud + htmx), shared with other front-ends.
```

bunyip **owns all domain-specific code**. The generic, domain-free kernel
(errors, responses, validation, request_id/security_headers middleware, and the
generic jwt/encryption/password services) is `dunite-core`, consumed as a
**git dependency** from the Forgejo repo
`https://dev.a8n.run/psa-systems/dunite`. The dunite repo is anonymously
readable, so builds need no token (an optional `DUNITE_GIT_TOKEN` / buildkit
secret `dunite_token` is honoured for mirrors that require auth). Nothing in
dunite is bunyip-specific; nothing domain-specific lives in dunite.

All four dunite crates are pinned by `rev` (not `branch = "main"`), so moving
bunyip onto a newer dunite is an explicit one-line manifest diff in a bunyip PR
rather than a silent lockfile change (F6). Bumping means editing the
`rev` in `crates/bunyip-{domain,oci,oidc}/Cargo.toml` and re-running
`cargo update --package dunite-core --package dunite-download --package dunite-oci --package dunite-oidc`.

Dependency direction (strictly downward): `bunyip-api -> bunyip-oci/oidc -> bunyip-domain -> dunite-core (git)`. `bunyip-web` is a standalone binary (talks to bunyip-api over /v1).

Ports: bunyip-api listens on `APP_PORT=4401`; bunyip-web on `4400`. bunyip-api
is also bunyip's OIDC issuer (it serves `/.well-known/*` + `/oauth2/*`).

## Build / dev

`just` drives everything (see `justfile`):

- `just dev` / `just dev-detach` - full local stack (postgres + api + web) via `compose.dev.yml`.
- `just dev-sso` - Traefik-routed stack on `*.dev.example.net` (layers `compose.dev-sso.yml` on top). Cross-repo (bunyip + mokosh-server + mokosh-apps), Nebula topology, OIDC client registration, and every spin-up obstacle are documented in `docs/dev-sso-three-repo-runbook.md` - read it before touching dev-sso infra or onboarding a dev box.
- `just check` - fmt + clippy + build + docker builder stage. `just test`, `just typecheck`, `just lint`, `just fmt`.
- `just build-docker` - both production images (`build-docker-export` extracts the api static binary). `just migrate` / `migrate-revert`.
- `just create-release <major|minor|hotfix>` - bump `[workspace.package].version`, push the branch, open the release PR; merging that PR releases on its own (`.forgejo/workflows/create-release.yml` fires on merge via `pull_request_target` and the reusable workflow creates the `vX.Y.Z` tag, release and images; the old `publish-release` manual step was removed).
  Comes from `common.just`; `release_layout := "virtual-workspace"` in the root justfile is what selects the `[workspace.package]` bump and the `cargo update --workspace` lock sync (workspace-scoped, so external dependencies including the dunite git dep are left where they are, per F6).
  That `cargo` call runs on the HOST, so unlike the recipe it replaced it needs a host toolchain; moving it back into a container is tracked separately.

Production runs the published images via `compose.yml` (api + web + postgres,
images under `git.example.com/example-org-private/{bunyip-api,bunyip-web}`).

## Branch model

Every change merges into `develop` by pull request. A PR into `develop` compiles
nothing: it runs the specification scope check, spelling, dprint formatting,
`cargo fmt`, guards, the secrets scan and the dependency audit. A PR into `main`
adds the Rust job (`check-rust`: clippy, build, tests) and the API image
builder stage. A PR from `specification` runs only the specification scope
check, spelling, formatting and the secrets scan, and a title or label edit
runs only the scope check. Nothing triggers on a push to `develop`; a push to
`main` runs `guards` and `secrets`, the deployed-instance E2E suite, the docs
publish and the image builds (`bunyip-api:latest`/`bunyip-web:latest`). Tag
pushes `v*` publish `:vX.Y.Z` unchanged. See SPEC-3.40 and section 15 in
`docs/specification.md`.

## The `common` submodule

The task runner's shared half is `psa-systems/common`, vendored as the `common`
submodule and imported by the root `justfile` (`import 'common/common.just'`).
It owns `pre-commit` and its two variants, `check-tree-ownership`,
`ensure-bind-sources`, `install-hooks`, `create-release` (and its layout
variants `create-release-generic`, `create-release-workspace`,
`create-release-virtual-workspace`, `create-release-node`), and `check-justfile`;
the root justfile configures them through
variables (`app`, `compose_service`, `dev_bind_sources`, `pre_commit_prepare`,
`clippy_args`, `compile_args`, `test_args`, `release_layout`) and must never
redefine one. Two of those variables carry the `./secrets/oidc` bind source the
api service mounts. `dev_bind_sources := "secrets/oidc target bunyip-web/node_modules"`
is what stops the daemon materializing a path as root while it resolves a
mount, which `check-tree-ownership` then fails every commit in the clone on:
`secrets/oidc` is the api's bind source, and `target`
and `bunyip-web/node_modules` are the mount points of the `cargo-target` and
`web-node-modules` named volumes that `compose.dev.yml` nests under the
`.:/app` bind. `ensure-bind-sources` creates each host-owned and
repairs an empty root-owned one, and common runs it ahead of the prepare step
in both pre-commit variants.
`pre_commit_prepare := "ensure-oidc-keys"` then generates the Ed25519 keypair
into it on the host, the part that is bunyip-specific. `check-justfile` fails
the hook and the `Check` workflow when a common-owned recipe is redefined
locally, which is the whole point of adopting it: a forked recipe silently stops
receiving shared fixes. A fresh clone needs `git submodule update --init` or
the import is a parse error, and CI checks out with `submodules: true`. Bumping
common means updating the submodule and committing the new gitlink. The release
CI half is the same split: `.forgejo/workflows/create-release.yml` is a caller
stub for `psa-systems/common/.forgejo/workflows/create-release.yml`, pinned to the submodule's commit, which
builds the changelog with `git log --oneline --first-parent` (one line per
merged PR, not one per branch commit) and reads the org-level `FORGEJO_PAT`
through `secrets: inherit`. Every `common` reference in a workflow names the
submodule's commit (`@<sha> # main`), so a bump moves them together.
`.forgejo/workflows/check.yml` takes the Rust, spelling, specification and secrets
checks from `common`, and keeps ~20 repo-specific guard steps (migrations,
workflow shell and secrets, serde compatibility, brand/price/copy/theme
literals, CSS currency, cache mounts and keys, publish triggers) plus the
api-image builder stage, none of which the shared actions can express.

### Post-bump setup after this submodule bump

common's hook rework retired the `pre_commit_prepare` dispatch and the compiling steps that used to run from `pre-push`. After pulling this PR:

- Run `just ensure-oidc-keys` once per clone. The hook no longer calls it, but the recipe itself is unchanged; it stays idempotent.
- Re-run `just install-hooks` once so the new `commit-msg` and `pre-push` hook bodies are installed.
- Export `INTERNAL_NAMES_PROJECT_KEYS` (and the matching `INTERNAL_NAMES_HOSTS`, `INTERNAL_NAMES_IPS`, `INTERNAL_NAMES_REPOS`) in the developer shell. Without them, `check-tracker-refs` and `check-internal-names` exit 2 and fail the push. The values are organization-wide; per PSTD-1.2.8 they must not be stored in any repository.

The tracked tree still carries about 5,500 `KEY-<digits>` references
(PSTD-1.2.5 violations). None break CI today because no workflow calls
`check-tracker-refs`, but the local `pre-push` hook will fail on them for
anyone with `INTERNAL_NAMES_PROJECT_KEYS` set. Cleanup is tracked in a
dedicated follow-up. In the meantime, `--no-verify` is not acceptable (see
`~/.claude/CLAUDE.md`): a push that hits a ref either removes it or marks
the line with the `PSTD-1.2.5: ignore-line` exemption (see
common/README.md).

## Toolchain / checks on toolchain-less dev boxes

The canonical Rust toolchain is pinned in `rust-toolchain.toml` (currently
1.100.1, matching the `rust-builder-*:*-rust1.100.1-*`
images and CI). Bumping it means fixing any newly-promoted clippy/rustfmt
lints in the same PR so `just check` stays green everywhere.

Dev boxes have **no local Rust toolchain**, so run `just check-container`. It
wraps fmt + clippy + workspace tests (`--all-targets`: unit, integration, and
doc tests) in the pinned rust-builder image with named cache volumes for the
cargo registry and target dir (so repeated runs stay incremental).

The image's rustup honours `rust-toolchain.toml`, so the pin (not the image
default) decides the compiler version. CI (`.forgejo/workflows/check.yml`)
gates on the pull request target, as the Branch model above says. In the
Rust job the shared `classify-diff` action labels the diff `code`,
`comments-only` or `non-code`: `cargo fmt --check` runs unless the diff is
`non-code`, and Clippy and the tests run only on a `code` diff.

## Critical conventions

A new convention adds one index line here and its full text in [`docs/invariants/`](docs/invariants/).

### Build, CI and repo tooling

- Public docs: only `docs/public/` (the sarracenia walk root) is published under `/docs/bunyip`: to `DOCS_STOREFRONT_URL_STAGING` on every `main` push, to `DOCS_STOREFRONT_URL_PRODUCTION` on every published release (tokens `DOCS_SARRACENIA_TOKEN_STAGING` and `DOCS_SARRACENIA_TOKEN_PRODUCTION`). The rest of `docs/` is internal and NOT published.
- [sqlx](docs/invariants/build-ci.md#sqlx): Only bunyip-oidc uses `sqlx::query!`; build with `SQLX_OFFLINE=true` and commit a regenerated `.sqlx/`.
- [Migrations](docs/invariants/build-ci.md#migrations): Committed migrations are immutable: fix forward with a new file, never edit one on `main`.
- [Images](docs/invariants/build-ci.md#images): Pinned per-binary cargo-chef images, locked cache mounts.
- [Workflow shell](docs/invariants/build-ci.md#workflow-shell): Every workflow job runs `nu {0}` via `defaults.run.shell`; no Bash steps.
- [Scripts are Nushell](docs/invariants/build-ci.md#scripts-are-nushell): Every `scripts/` file is a Nushell script; no `.sh` or POSIX shebang.
- [Conformance](docs/invariants/build-ci.md#conformance): Follow `../governance/`; version metadata is version + hash + date.
- [Forgejo org](docs/invariants/build-ci.md#forgejo-org): Repo lives in `psa-systems`; images publish to `example-org-private`.
- [No em-dashes](docs/invariants/build-ci.md#no-em-dashes): No em-dash in any output or artifact.
- [Renovate](docs/invariants/build-ci.md#renovate): The caller passes `RENOVATE_CI_TOKEN` under the name the reusable workflow reads.
- [Specification citations](docs/invariants/build-ci.md#specification-citations): Every `SPEC-<section>.<n>` id in `docs/specification.md` is cited at its site with a 1-2 line comment, never restating the text.

### Configuration, secrets and feature flags

- [Feature flags](docs/invariants/config.md#feature-flags): New switches are `Feature` registry rows, off by default.
- [At-rest encryption](docs/invariants/config.md#at-rest-encryption): One `APP_ENCRYPTION_KEY` key set protects every encrypted column.
- [Startup config validation](docs/invariants/config.md#startup-config-validation): Classify every env var in `ENV_INVENTORY`; report all failures, never `panic!`.
- [Configuration providers](docs/invariants/config.md#configuration-providers): Resolve `database` > `file` > `environment` via `ConfigStack`.
- [Secret sourcing (two tiers)](docs/invariants/config.md#secret-sourcing-two-tiers): Group-1 secrets are files; Group-2 use `SECRETS_STORAGE`.
- [Break-glass password reset](docs/invariants/config.md#break-glass-password-reset): `break-glass-password-reset --i-understand` mints an out-of-band reset URL for the SMTP-outage case, audited as `break_glass_password_reset`.
- [Host secrets and config](docs/invariants/config.md#host-secrets): `/v1/host/secrets/{KEY}` and `/v1/host/config/{KEY}` serve a registry key to an allow-listed machine client, one list each.
- [Hostname literals](docs/invariants/config.md#hostname-literals): New migrations may not seed per-environment hostnames; configuration-driven seeding is the pattern.
- [Settings archive](docs/invariants/config.md#settings-archive): Settings move as one passphrase-encrypted file through the `settings-export`/`settings-import` CLI and the super-admin `/admin/settings-archive` page (`POST /v1/admin/settings-archive/export` and `/import`); import replaces, never merges.

### Branding and email

- [Email templates](docs/invariants/branding.md#email-templates): Email subjects take the product name from the branding record, not `APP_NAME`.
- [Branding](docs/invariants/branding.md#branding): Product copy lives in the one `branding` row; empty means omitted, never a literal.
- [Brand assets and the palette](docs/invariants/branding.md#brand-assets-and-the-palette): Brand images and palette live on the branding record.

### Performance and caching

- [Rate limiting](docs/invariants/performance.md#rate-limiting): `RateLimitFloor` caps every api route from a cached snapshot; the whitelist check is cached too.
- [One verification per request](docs/invariants/performance.md#one-verification-per-request): Verify tokens once via `verify_once`; reuse the row.
- [BFF chrome fetches](docs/invariants/performance.md#bff-chrome-fetches): Read per-render payloads via `TtlCache` on `AppState`.
- [Response compression](docs/invariants/performance.md#response-compression): api `Compress` wraps the primary stack; streamed responses call `mark_uncompressed`.
- [Static assets and the first-load payload](docs/invariants/performance.md#static-assets-and-the-first-load-payload): Version every `/assets` reference via `asset()`.
- [BFF response compression](docs/invariants/performance.md#bff-response-compression): bunyip-web's compression predicate exempts archive content types.
- [Database pool sizing](docs/invariants/performance.md#database-pool-sizing): Pools are 10, measured; raise only on acquire timeouts, with PostgreSQL's limit.
- [Argon2 off the workers](docs/invariants/performance.md#argon2-off-the-workers): Request-path Argon2 runs on the blocking pool via `argon2_offload`.

### API and web boundary

- [Mailer relay](docs/invariants/api-web.md#mailer-relay): `POST /v1/mailer/send` is the suite's send-only relay, authed by machine client.
- [Unknown hosts](docs/invariants/api-web.md#unknown-hosts): Unknown hosts get a 404 plus timed redirect to the apex, never a 301/302.
- [Wire compatibility](docs/invariants/api-web.md#wire-compatibility): Response fields take `#[serde(default)]`; renames go expand/contract.
- [Cookies](docs/invariants/api-web.md#cookies): `Secure` comes from `Config::cookies_secure(&req)`, never `is_production()`.
- [Single-use tokens](docs/invariants/api-web.md#single-use-tokens): Consume with a guarded `UPDATE ... used_at IS NULL` and branch on the result.
- [OCI errors log their cause](docs/invariants/api-web.md#oci-errors-log-their-cause): Every `OciError::Internal` goes through `errors::context`, which logs first.
- [Two-factor setup](docs/invariants/api-web.md#two-factor-setup): Setup 409s an enrolled account, needs the password, and binds confirm to a one-time setup token.
- [Feedback spam classifier](docs/invariants/api-web.md#feedback-spam-classifier): Four weak signals, first match wins; admin reviews via mark/unmark-spam.
- [Login approval](docs/invariants/api-web.md#login-approval): `/login/approval` gates on the `bunyip_approval` cookie and clears it only on a verified code.

### UI

- [Scrollbars](docs/invariants/ui.md#scrollbars): Thumb-only scrollbars that hide at rest; never `scrollbar-width: none`.
- [Committed CSS is current](docs/invariants/ui.md#committed-css-is-current): Committed `styles.css` must equal a rebuild; crates need `@source`.
- [UI copy](docs/invariants/ui.md#ui-copy): Title Case section names, `…` ellipses, terse empty states, no issue keys in copy.
- [Prices and deadlines in copy](docs/invariants/ui.md#prices-and-deadlines-in-copy): Prices and deadlines come from live data, never literals.
- [Password inputs](docs/invariants/ui.md#password-inputs): Password forms use `password_field` plus the submit guard.
- [Authenticated navigation](docs/invariants/ui.md#authenticated-navigation): Nav comes from `shell_nav_sections()` so it renders below `md`.
- [Theme tokens](docs/invariants/ui.md#theme-tokens): Paint every surface from semantic tokens; the shell has no color literal.
- [A button's `extra` never fights its variant](docs/invariants/ui.md#a-buttons-extra-never-fights-its-variant): New color or size means a new variant or size, not `extra`.
- [Amber contrast](docs/invariants/ui.md#amber-contrast): Amber text uses the measured shades and meets AA over the tinted composite.
- [Fetched list states](docs/invariants/ui.md#fetched-list-states): Fetched lists show unreachable, empty and populated distinctly.
- [Toast dismissal](docs/invariants/ui.md#toast-dismissal): Error toasts wait for a click; others auto-dismiss scaled to message length.
- [Audit Log filters](docs/invariants/ui.md#audit-log-filters): `user_id`, `since`/`severity`/`action` chips, and `q` search, with their fixed option lists.
