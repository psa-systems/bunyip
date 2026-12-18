// Type-only companion to target-environment.mjs, so e2e/lib/env.ts can derive
// a literal TargetEnvironment union from the import instead of redeclaring
// the tuple. Keep this tuple's values in sync with the runtime array in
// target-environment.mjs.
export declare const TARGET_ENVIRONMENTS: readonly ['staging', 'production'];
