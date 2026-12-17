#!/usr/bin/env nu

# SPEC-3.40.11: shape guard for the develop branch flow across the workflows
# SPEC-3.40 constrains. Fails the recipe when a trigger set, a job condition,
# the concurrency rule, a workflow name or the image-publisher mode table drifts.
#
# Run as:
#   scripts/check-develop-model.nu             # the real gate
#   scripts/check-develop-model.nu --self-test # build a broken fixture, assert it fails
#
# Exit codes:
#   0  every check passes, or the self-test's negative fixture failed as expected
#   1  one or more checks fail (each is printed to stderr first)
#   2  a file the script must read is missing, or the self-test fixture passed

const WORKFLOWS = ".forgejo/workflows"

# Jobs that run for a PR from `specification` (common PSTD-1.1.9).
const SPEC_JOBS = [specification spelling formatting secrets]

def load [name: string]: nothing -> record {
    open --raw ([$WORKFLOWS $name] | path join) | from yaml
}

def on-of [doc: record]: nothing -> record {
    # YAML 1.1 parsers may turn the key `on` into a boolean
    if ("on" in ($doc | columns)) { $doc | get on } else { $doc | get "true" }
}

def branches-of [on: record, event: string]: nothing -> list<string> {
    let trigger = ($on | get --optional $event)
    if $trigger == null { return [] }
    $trigger | get --optional branches | default []
}

def job-if [doc: record, job: string]: nothing -> string {
    $doc | get jobs | get --optional $job | default {} | get --optional if | default "" | into string
}

# SPEC-3.40.3, SPEC-3.40.4, SPEC-3.40.1, SPEC-3.40.2, SPEC-3.40.5, SPEC-3.40.6, SPEC-3.40.12
def check-yml []: nothing -> list<string> {
    let doc = (load "check.yml")
    let on = (on-of $doc)
    mut f = []

    if (branches-of $on "push") != ["main"] {
        $f = ($f | append "check.yml: on.push.branches must be exactly [main] (SPEC-3.40.3)")
    }
    if ($on | get --optional push | default {} | get --optional paths) != null {
        $f = ($f | append "check.yml: on.push must carry no paths filter (SPEC-3.40.3)")
    }
    let pr = ($on | get --optional pull_request | default {})
    if ($pr | get --optional branches | default [] | sort) != [develop main] {
        $f = ($f | append "check.yml: on.pull_request.branches must be [develop, main] (SPEC-3.40.4)")
    }
    if ($pr | get --optional paths) != null or ($pr | get --optional paths-ignore) != null {
        $f = ($f | append "check.yml: on.pull_request must carry no paths filter (SPEC-3.40.4)")
    }
    let types = ($pr | get --optional types | default [] | sort)
    if $types != [edited labeled opened reopened synchronize unlabeled] {
        $f = ($f | append "check.yml: on.pull_request.types must be the six activities of common PSTD-1.1.14")
    }
    if ($doc | get concurrency.cancel-in-progress) != "${{ github.event_name == 'pull_request' }}" {
        $f = ($f | append "check.yml: concurrency must cancel only on pull_request (SPEC-3.40.5)")
    }

    let jobs = ($doc | get jobs)
    for job in [specification spelling formatting rust-fmt rust builder-stage guards secrets dependency-scan] {
        if not ($job in ($jobs | columns)) {
            $f = ($f | append $"check.yml: job `($job)` is missing (SPEC-3.40)")
            continue
        }
        let name = ($jobs | get $job | get --optional name | default "")
        if ($name | str trim | is-empty) or ($name | str downcase) == "check" {
            $f = ($f | append $"check.yml: job `($job)` needs a name that states what it checks (common PSTD-1.3.11)")
        }
        let cond = (job-if $doc $job)
        if $job != "specification" and not ($cond | str contains "github.event.action != 'edited'") {
            $f = ($f | append $"check.yml: job `($job)` must skip an edited, labeled or unlabeled run (common PSTD-1.1.14)")
        }
        if not ($job in $SPEC_JOBS) and not ($cond | str contains "github.head_ref != 'specification'") {
            $f = ($f | append $"check.yml: job `($job)` must skip a PR from specification (common PSTD-1.1.9)")
        }
    }
    for job in [rust builder-stage] {
        let cond = (job-if $doc $job)
        if not ($cond | str contains "github.event_name == 'pull_request'") or not ($cond | str contains "github.base_ref == 'main'") {
            $f = ($f | append $"check.yml: job `($job)` must gate on a pull_request whose base is main (SPEC-3.40.2, SPEC-3.40.12)")
        }
    }
    let scan = (job-if $doc "dependency-scan")
    if not ($scan | str contains "github.event_name == 'pull_request'") or ($scan | str contains "base_ref") {
        $f = ($f | append "check.yml: dependency-scan must gate on pull_request with no target-branch gate (SPEC-3.40.6)")
    }
    $f
}

# SPEC-3.40.7, SPEC-3.40.8
def image-yml [name: string]: nothing -> list<string> {
    let doc = (load $name)
    let on = (on-of $doc)
    mut f = []
    if (branches-of $on "push") != ["main"] {
        $f = ($f | append $"($name): on.push.branches must be exactly [main] (SPEC-3.40.7, SPEC-3.40.8)")
    }
    let body = (open --raw ([$WORKFLOWS $name] | path join))
    for marker in ['$event == "push" and $ref_name == "main"' '"latest"' '"dry-run"'] {
        if not ($body | str contains $marker) {
            $f = ($f | append $"($name): mode resolver must carry `($marker)` (SPEC-3.40.7)")
        }
    }
    $f
}

# SPEC-3.40.9, SPEC-3.40.10, SPEC-3.9.1, SPEC-3.9.4
def trigger-workflows []: nothing -> list<string> {
    mut f = []
    for name in ["e2e.yml" "publish-docs.yml"] {
        if (branches-of (on-of (load $name)) "push") != ["main"] {
            $f = ($f | append $"($name): on.push.branches must be exactly [main] (SPEC-3.40.9, SPEC-3.40.10)")
        }
    }
    let pr = (load "e2e-pr.yml")
    if ($pr | get name) != "Check" {
        $f = ($f | append "e2e-pr.yml: the workflow must be named Check (SPEC-3.9.1)")
    }
    if (branches-of (on-of $pr) "pull_request" | sort) != [develop main] {
        $f = ($f | append "e2e-pr.yml: on.pull_request.branches must be [develop, main] (SPEC-3.9.1)")
    }
    if not ((job-if $pr "e2e-pr") | str contains "github.base_ref == 'main'") {
        $f = ($f | append "e2e-pr.yml: job e2e-pr must run only for a PR into main (SPEC-3.9.4)")
    }
    if not ((job-if $pr "classify-diff") | str contains "github.head_ref != 'specification'") {
        $f = ($f | append "e2e-pr.yml: job classify-diff must skip a PR from specification (common PSTD-1.1.9)")
    }
    $f
}

# common PSTD-1.3.13, PSTD-2.2.1, PSTD-2.2.4: every pull_request workflow is named Check
# and lists develop and main; no workflow triggers on a push to develop.
def all-workflows []: nothing -> list<string> {
    mut f = []
    for path in (glob $"($WORKFLOWS)/*.yml") {
        let name = ($path | path basename)
        let doc = (load $name)
        let on = (on-of $doc)
        if "develop" in (branches-of $on "push") {
            $f = ($f | append $"($name): must not trigger on a push to develop (common PSTD-2.2.4)")
        }
        if ($on | get --optional pull_request) != null {
            if ($doc | get --optional name) != "Check" {
                $f = ($f | append $"($name): a workflow that runs for a pull request must be named Check (common PSTD-1.3.13)")
            }
            let b = (branches-of $on "pull_request" | sort)
            if not ("develop" in $b and "main" in $b) {
                $f = ($f | append $"($name): pull_request.branches must list develop and main (common PSTD-2.2.1)")
            }
        }
    }
    $f
}

def run []: nothing -> int {
    for name in [check.yml build-api.yml build-web.yml e2e.yml e2e-pr.yml publish-docs.yml] {
        if not ([$WORKFLOWS $name] | path join | path exists) {
            print --stderr $"FAIL: ($WORKFLOWS)/($name): expected workflow file is missing"
            return 2
        }
    }
    let failures = (
        (check-yml)
        | append (image-yml "build-api.yml")
        | append (image-yml "build-web.yml")
        | append (trigger-workflows)
        | append (all-workflows)
    )
    if ($failures | is-not-empty) {
        for f in $failures { print --stderr $"FAIL: ($f)" }
        print --stderr $"check-develop-model: ($failures | length) failure\(s)"
        return 1
    }
    print "check-develop-model: develop branch flow shape is intact"
    0
}

# Returns 0 when the negative fixture fails as expected, 2 when it passes.
def self-test []: nothing -> int {
    let tmp = (mktemp --tmpdir --directory)
    let dir = ([$tmp ".forgejo" "workflows"] | path join)
    mkdir $dir
    "name: Check\non:\n  push:\n    branches: [develop, main]\n  pull_request:\n    branches: [main]\njobs:\n  cargo:\n    runs-on: x\n" | save --force ([$dir "check.yml"] | path join)
    for name in [build-api.yml build-web.yml e2e.yml e2e-pr.yml publish-docs.yml] {
        "name: Other\non:\n  push:\n    branches: [develop]\njobs: {}\n" | save --force ([$dir $name] | path join)
    }
    let script = ([$env.FILE_PWD "check-develop-model.nu"] | path join)
    let result = (do { cd $tmp; ^nu $script | complete })
    rm --recursive $tmp
    if $result.exit_code == 1 {
        print "check-develop-model: self-test passed (negative fixture fails as expected)"
        return 0
    }
    print --stderr $"FAIL: self-test produced exit code ($result.exit_code); the guard must fail a broken fixture"
    2
}

def main [--self-test] {
    exit (if $self_test { self-test } else { run })
}
