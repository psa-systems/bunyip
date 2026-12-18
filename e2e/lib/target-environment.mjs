// Single declaration of the E2E target-environment allowlist. Imported by
// both `e2e/lib/env.ts` (Playwright) and `e2e/scripts/health-check.mjs`
// (plain Node, no build step) so the two consumers cannot drift: adding or
// renaming a value means editing this file only.
export const TARGET_ENVIRONMENTS = ['staging', 'production'];
