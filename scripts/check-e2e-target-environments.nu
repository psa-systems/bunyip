#!/usr/bin/env nu

# E2E target-environment single-source gate.
#
# e2e/lib/env.ts and e2e/scripts/health-check.mjs both validate
# E2E_TARGET_ENVIRONMENT against the same allowlist, but health-check.mjs is a
# plain Node script run directly by CI, not through the Playwright env.ts
# module, so the allowlist used to be two byte-identical literal arrays kept
# in sync only by a comment. e2e/lib/target-environment.mjs now declares it
# once; this gate fails the build the moment either consumer stops importing
# that module and goes back to a local literal, so a future value addition
# cannot update one consumer and miss the other.
#
# Usage:
#   scripts/check-e2e-target-environments.nu
#   scripts/check-e2e-target-environments.nu --self-test

const SHARED_FILE = "e2e/lib/target-environment.mjs"
const ENV_FILE = "e2e/lib/env.ts"
const HEALTH_CHECK_FILE = "e2e/scripts/health-check.mjs"

# The quoted string literals inside the shared module's TARGET_ENVIRONMENTS
# array, in source order.
def shared-values [content: string]: nothing -> list<string> {
    $content
    | parse --regex "export const TARGET_ENVIRONMENTS = \\[([^\\]]*)\\];"
    | get capture0.0
    | parse --regex "'([^']*)'"
    | get capture0
}

# A consumer is compliant when it imports TARGET_ENVIRONMENTS from the shared
# module and does not also declare its own local literal array of that name.
def imports-shared [content: string]: nothing -> bool {
    let has_import = ($content =~ "TARGET_ENVIRONMENTS.*from '.*target-environment\\.mjs'")
    let has_local_literal = ($content =~ "const TARGET_ENVIRONMENTS = \\[")
    $has_import and (not $has_local_literal)
}

def check-all [shared: string, env_ts: string, health_check: string]: nothing -> list<string> {
    mut problems = []

    let values = (shared-values $shared)
    if ($values | is-empty) {
        $problems = ($problems | append $"($SHARED_FILE) does not declare a non-empty TARGET_ENVIRONMENTS array")
    }

    if not (imports-shared $env_ts) {
        $problems = ($problems | append $"($ENV_FILE) must import TARGET_ENVIRONMENTS from ($SHARED_FILE) instead of declaring its own array")
    }

    if not (imports-shared $health_check) {
        $problems = ($problems | append $"($HEALTH_CHECK_FILE) must import TARGET_ENVIRONMENTS from ($SHARED_FILE) instead of declaring its own array")
    }

    $problems
}

def self-test []: nothing -> nothing {
    mut ok = true

    let shared = (open --raw $SHARED_FILE | decode utf-8)
    let env_ts = (open --raw $ENV_FILE | decode utf-8)
    let health_check = (open --raw $HEALTH_CHECK_FILE | decode utf-8)

    let clean = (check-all $shared $env_ts $health_check)
    if ($clean | is-not-empty) {
        print --stderr $"self-test FAILED: gate reports a mismatch against the real tree: ($clean | to nuon)"
        $ok = false
    } else {
        print "self-test ok: gate agrees the real tree matches"
    }

    # Simulate the pre-fix state: env.ts reinstates its own local literal
    # array instead of importing the shared module.
    let injected_env_ts = ($env_ts | str replace "import { TARGET_ENVIRONMENTS } from './target-environment.mjs';" "const TARGET_ENVIRONMENTS = ['staging', 'production'];")
    if $injected_env_ts == $env_ts {
        print --stderr "self-test FAILED: injection anchor not found in env.ts"
        $ok = false
    } else {
        let dirty = (check-all $shared $injected_env_ts $health_check)
        if ($dirty | is-empty) {
            print --stderr "self-test FAILED: gate misses env.ts reintroducing a local literal array"
            $ok = false
        } else {
            print "self-test ok: gate catches env.ts reintroducing a local literal array"
        }
    }

    # Simulate health-check.mjs reinstating its own local literal array.
    let injected_health_check = ($health_check | str replace "import { TARGET_ENVIRONMENTS } from '../lib/target-environment.mjs';" "const TARGET_ENVIRONMENTS = ['staging', 'production'];")
    if $injected_health_check == $health_check {
        print --stderr "self-test FAILED: injection anchor not found in health-check.mjs"
        $ok = false
    } else {
        let dirty = (check-all $shared $env_ts $injected_health_check)
        if ($dirty | is-empty) {
            print --stderr "self-test FAILED: gate misses health-check.mjs reintroducing a local literal array"
            $ok = false
        } else {
            print "self-test ok: gate catches health-check.mjs reintroducing a local literal array"
        }
    }

    if not $ok { exit 1 }
}

def main [
    --self-test # prove the gate catches each consumer reintroducing a local literal, then exit
]: nothing -> nothing {
    if $self_test {
        self-test
        return
    }

    let shared = (open --raw $SHARED_FILE | decode utf-8)
    let env_ts = (open --raw $ENV_FILE | decode utf-8)
    let health_check = (open --raw $HEALTH_CHECK_FILE | decode utf-8)

    let problems = (check-all $shared $env_ts $health_check)
    if ($problems | is-not-empty) {
        for p in $problems {
            print --stderr $"error: ($p)"
        }
        exit 1
    }

    let values = (shared-values $shared)
    print $"check-e2e-target-environments: ($SHARED_FILE) declares ($values | to nuon) once, imported by ($ENV_FILE) and ($HEALTH_CHECK_FILE)"
}
