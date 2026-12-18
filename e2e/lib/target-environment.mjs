// Single source of truth for the allowed E2E_TARGET_ENVIRONMENT values.
// Imported by e2e/lib/env.ts (Playwright runtime, via the sibling
// target-environment.d.mts for types) and e2e/scripts/health-check.mjs (a
// plain Node script run directly by CI, with no TypeScript build step), so a
// value can never be added to one consumer and missed in the other.
export const TARGET_ENVIRONMENTS = ['staging', 'production'];
