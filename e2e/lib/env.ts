// Centralised env-var access for the bunyip E2E suite. Required vars fail loud
// so a misconfigured CI run dies with a clear message instead of a confusing
// mid-test 401/redirect.

import { config as loadEnv } from 'dotenv';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TARGET_ENVIRONMENTS } from './target-environment.mjs';

// Load e2e/.env BEFORE reading process.env so dotenv-only values are visible
// to every consumer. CI injects the same vars from Forgejo secrets, so a
// missing file is fine (override:false keeps real env winning).
const here = dirname(fileURLToPath(import.meta.url));
// SPEC-3.36.1
loadEnv({ path: resolve(here, '..', '.env'), override: false });

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value.trim() === '') {
    throw new Error(
      `Missing required env var ${name}. Set it in e2e/.env (local) or as a ` +
        `Forgejo Actions secret (CI). See e2e/README.md.`,
    );
  }
  return value.trim();
}

function optional(name: string): string | undefined {
  const value = process.env[name];
  return value === undefined || value.trim() === '' ? undefined : value.trim();
}

// Derive the OP/API host from the hub-web host by prepending `api.`. bunyip's
// canonical deploys serve the hub at the top-level host and the API/OP at
// the `api.` subdomain (e.g. hub `example.com` -> API `api.example.com`).
// Returns null when the hub host is already prefixed or the URL cannot be
// parsed. internal hostnames previously named in this comment
// were removed; the per-environment hub host is operator-supplied
// (`${BUNYIP_HOST}` in `docs/self-hosting.md`'s Topology section), not a
// fixed pair tracked here or in the docs.
// SPEC-3.36.3
function deriveApiBase(hubUrl: string): string | null {
  try {
    const u = new URL(hubUrl);
    if (u.hostname.startsWith('api.')) return null;
    return `${u.protocol}//api.${u.hostname}`;
  } catch (err) {
    // an unparsable E2E_BASE_URL silently became null and then
    // `apiBaseURL` fell through to the hub host; surface the parse failure
    // so the operator sees the malformed input they typed.
    console.warn(`[env] deriveApiBase: E2E_BASE_URL=${JSON.stringify(hubUrl)} is not a valid URL: ${String(err)}`);
    return null;
  }
}

// Required: no domain is ever hardcoded as a fallback. The per-environment
// hub host is operator-supplied (`${BUNYIP_HOST}` in `docs/self-hosting.md`'s
// Topology section); set `E2E_BASE_URL` to that deployment's actual hub
// origin. Strip a trailing slash so `${base}${route}` (e.g. in
// discoverOidc) never produces a double slash like
// `https://api.example.com//v1/...`, mirroring the gate scripts' own
// normalisation.
const stripTrailingSlash = (u: string): string => u.replace(/\/+$/, '');

const hubBaseURL = stripTrailingSlash(required('E2E_BASE_URL'));
const derivedApi = deriveApiBase(hubBaseURL);
// The OIDC OP and the `/v1/*` JSON API are the SAME host on bunyip (bunyip-api
// serves both under `api.<tld>`). E2E_OP_BASE_URL is supplied explicitly in CI
// (= OIDC_ISSUER_*); locally it falls back to `api.<hub host>`.
const opBaseURL = stripTrailingSlash(optional('E2E_OP_BASE_URL') ?? derivedApi ?? hubBaseURL);
const apiBaseURL = stripTrailingSlash(optional('E2E_API_BASE_URL') ?? opBaseURL);

// Whether the run targets production. Billing write specs skip on production
// so a manual prod dispatch never creates a live subscription. The value comes
// from E2E_TARGET_ENVIRONMENT (staging | production); a missing or unknown
// value aborts loud rather than silently letting billing writes run.
// TARGET_ENVIRONMENTS itself lives in target-environment.mjs, the single
// declaration shared with e2e/scripts/health-check.mjs.
// SPEC-3.36.4
type TargetEnvironment = (typeof TARGET_ENVIRONMENTS)[number];

function readTargetEnvironment(): TargetEnvironment {
  const value = required('E2E_TARGET_ENVIRONMENT');
  if ((TARGET_ENVIRONMENTS as readonly string[]).includes(value)) {
    return value as TargetEnvironment;
  }
  throw new Error(
    `E2E_TARGET_ENVIRONMENT=${JSON.stringify(value)} is not one of ${TARGET_ENVIRONMENTS.join(', ')}.`,
  );
}

const targetEnvironment = readTargetEnvironment();

// SPEC-3.36.2
export const env = {
  // Where a human browser hits bunyip-web (login form, /settings, /membership).
  // The `ui` project navigates here.
  baseURL: hubBaseURL,
  // Where bunyip-api serves the `/v1/*` JSON API. The `api` project and
  // teardown hit this host. Same host as the OP on bunyip.
  apiBaseURL,
  // Where the OIDC OP (authorize / token / userinfo / discovery) lives.
  opBaseURL,
  // Which deployment the run targets. Gates billing write specs via
  // isProduction; also read by health-check.mjs to pick the soft/hard hub probe.
  targetEnvironment,
  isProduction: targetEnvironment === 'production',
  get email() {
    return required('E2E_EMAIL');
  },
  get password() {
    return required('E2E_PASSWORD');
  },
  get tenantId() {
    return required('E2E_TENANT_ID');
  },
  get oidcClientId() {
    return required('E2E_OIDC_CLIENT_ID');
  },
  get oidcRedirectUri() {
    // Required: OIDC clients are registered with specific callback paths.
    // Defaulting to the bare deployment root produces invalid_redirect_uri
    // at /oauth2/authorize or /oauth2/token. Force an explicit registered URI.
    return required('E2E_OIDC_REDIRECT_URI');
  },
  get totpSecret() {
    // Required: the E2E account is expected to have 2FA on, mirroring the
    // production hardening posture. Setup drives the second factor by
    // generating a TOTP code from this base32 secret. See lib/login.ts.
    return required('E2E_TOTP_SECRET');
  },
  // Optional: a Stripe test-mode secret key (`sk_test_...`) used ONLY by
  // teardown to cancel test-mode subscriptions the billing specs create.
  stripeSecretKey: optional('E2E_STRIPE_SECRET_KEY'),
  // Optional: the staging mail-sink JMAP base URL with the E2E mailbox's
  // credentials embedded as basicAuth userinfo, e.g.
  // `https://e2e-sink%40dev.example.net:<APP_PASSWORD>@mail.dev.example.net` (Stalwart). The email-driven
  // specs read token-links from this mailbox over JMAP and address unique
  // plus-subaddresses of it. STAGING ONLY - production has no sink, so the
  // password-reset / magic-link / change-email specs skip when this is unset.
  mailSinkURL: optional('E2E_MAIL_SINK_URL'),
} as const;

// All env vars the suite cannot run without, in the order an operator would
// reasonably fill them in. Each entry pairs the var name with a one-line
// purpose so the aggregated error names what each missing value is for.
const REQUIRED: Array<{ name: string; purpose: string }> = [
  {
    name: 'E2E_BASE_URL',
    purpose: 'hub-web host the suite navigates to (e.g. https://example.com); no default',
  },
  { name: 'E2E_EMAIL', purpose: 'login email of the dedicated E2E account' },
  { name: 'E2E_PASSWORD', purpose: 'password for E2E_EMAIL' },
  { name: 'E2E_TENANT_ID', purpose: 'UUID of the dedicated E2E tenant' },
  { name: 'E2E_OIDC_CLIENT_ID', purpose: 'public PKCE client id for the OP token-flow test' },
  {
    name: 'E2E_OIDC_REDIRECT_URI',
    purpose: 'redirect_uri registered for E2E_OIDC_CLIENT_ID (must match exactly)',
  },
  {
    name: 'E2E_TOTP_SECRET',
    purpose: 'base32 TOTP secret for the E2E account, used to compute the second factor',
  },
];

/// Verify every required env var is present and non-empty. Aggregates ALL
/// missing names into a single error so the operator sees the full
/// configuration gap in one round trip instead of fixing-and-rerunning once
/// per missing key. Called from the `preflight` setup project so it runs
/// before any other project's tests.
// SPEC-3.36.5
export function preflightRequiredEnv(): void {
  const missing = REQUIRED.filter(({ name }) => {
    const value = process.env[name];
    return value === undefined || value.trim() === '';
  });
  if (missing.length === 0) return;
  const lines = missing.map(({ name, purpose }) => `  - ${name}: ${purpose}`);
  throw new Error(
    `Missing ${missing.length} required env var(s). Set in e2e/.env (local) or as ` +
      `Forgejo Actions secrets (CI). See e2e/README.md.\n${lines.join('\n')}`,
  );
}
