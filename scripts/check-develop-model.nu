#!/usr/bin/env nu

# SPEC-3.40.11: shape guard for the develop branch model across the workflows
# it constrains (check.yml, build-api.yml, build-web.yml, e2e.yml, e2e-pr.yml,
# publish-docs.yml). Fails the recipe when a trigger set, a job split, the
# concurrency rule, or the image-publisher mode table drifts from SPEC-3.40,
# so an edit that silently retires the develop model fails in guards instead
# of at the registry.
#
# The checks are textual (pattern match against each file's bytes) because the
# workflow YAML carries comments and embedded Nushell that a pure YAML parse
# would discard, and the SPEC pins those comments and that embedded code.
#
# Run as:
#   scripts/check-develop-model.nu            # the real gate
#   scripts/check-develop-model.nu --self-test # build a fixture, assert it fails, exit 0
#
# Exit codes:
#   0  every check passes, or self-test's negative fixture failed as expected
#   1  one or more checks fail (each one is printed to stderr first)
#   2  a configuration fault (the self-test's negative fixture passed, or a
#      file the script must read is missing)

def workflow-path [name: string]: nothing -> string {
    [".forgejo" "workflows" $name] | path join
}

# Fail-with-reason helper. Appends to `$failures` through a mutable return.
def check [description: string, predicate: bool]: nothing -> record<ok: bool, msg: string> {
    if $predicate {
        { ok: true, msg: "" }
    } else {
        { ok: false, msg: $description }
    }
}

# True when `line` matches `^  <head>:$` after trimming the trailing newline.
def line-starts-with-head [body: string, head: string]: nothing -> bool {
    let target = ("  " + $head + ":")
    $body | lines | any {|l| ($l | str trim --right) == $target }
}

# True when `line` matches `^\s*- <branch>\s*$` after trim.
def line-is-branch-entry [body: string, branch: string]: nothing -> bool {
    $body | lines | any {|l|
        let t = ($l | str trim)
        $t == ("- " + $branch) or $t == ('- "' + $branch + '"')
    }
}

# Check the Check workflow.
def run-check-yml [body: string]: nothing -> list<string> {
    mut failures = []

    # SPEC-3.40.3 and SPEC-3.40.4
    for branch in [develop main] {
        if not (line-is-branch-entry $body $branch) {
            $failures = ($failures | append $"check.yml: `($branch)` missing from a trigger branches list \(SPEC-3.40.3 / SPEC-3.40.4\)")
        }
    }
    # Both push and pull_request keys are present at trigger scope.
    if not (line-starts-with-head $body "push") {
        $failures = ($failures | append "check.yml: `on.push` is missing \(SPEC-3.40.3\)")
    }
    if not (line-starts-with-head $body "pull_request") {
        $failures = ($failures | append "check.yml: `on.pull_request` is missing \(SPEC-3.40.4\)")
    }

    # SPEC-3.40.1 / SPEC-3.40.2 / SPEC-3.40.6: every gated job in check.yml
    # gates on `pull_request`. There is no longer a `github.event_name ==
    # 'push'` guard at the job level; push events only run the lightweight
    # jobs (`guards`, `secrets`) which carry no `if:`.
    if not ($body | str contains "github.event_name == 'pull_request'") {
        $failures = ($failures | append "check.yml: no `github.event_name == 'pull_request'` guard found \(SPEC-3.40.1\)")
    }
    # The PR-only `check` job must appear by name.
    if not (line-starts-with-head $body "check") {
        $failures = ($failures | append "check.yml: PR-minimal job `check:` is missing \(SPEC-3.40.1\)")
    }
    # The `check-full` job must appear by name.
    if not (line-starts-with-head $body "check-full") {
        $failures = ($failures | append "check.yml: `check-full:` job is missing \(SPEC-3.40.2\)")
    }
    # The `dependency-scan` job must appear by name.
    if not (line-starts-with-head $body "dependency-scan") {
        $failures = ($failures | append "check.yml: `dependency-scan:` job is missing \(SPEC-3.40.6\)")
    }
    # SPEC-3.40.2: check-full must gate on a pull_request whose target is main
    # so a PR into develop stays fast and the heavy suite blocks only the
    # develop-to-main promotion (BUNYIP-1127). Textual presence check; a
    # rewrite that keeps the behavior but changes the wording must update this.
    if not ($body | str contains "github.base_ref == 'main'") {
        $failures = ($failures | append "check.yml: `check-full` must carry `github.base_ref == 'main'` in its `if:` so a PR into develop skips it \(SPEC-3.40.2\)")
    }
    # SPEC-3.40.6: dependency-scan runs on every PR regardless of target so
    # vulnerabilities are caught at PR time. Must NOT be gated on base_ref.
    if ($body | str contains "github.ref == 'refs/heads/develop'") {
        $failures = ($failures | append "check.yml: a job still carries the retired `github.ref == 'refs/heads/develop'` push gate; the heavy jobs now gate on `github.base_ref == 'main'` instead \(SPEC-3.40.2 / SPEC-3.40.6\)")
    }

    # SPEC-3.40.5: concurrency cancels only on pull_request.
    if not ($body | str contains "cancel-in-progress: ${{ github.event_name == 'pull_request' }}") {
        $failures = ($failures | append "check.yml: concurrency must cancel-in-progress only on pull_request \(SPEC-3.40.5\)")
    }

    $failures
}

# Check one image-publisher workflow.
def run-image-build-yml [name: string, body: string]: nothing -> list<string> {
    mut failures = []

    # SPEC-3.40.7, SPEC-3.40.8: push.branches lists main ONLY. develop is
    # retired (BUNYIP-1127) because the image is cut from main, not develop;
    # feature-* is retired because feature work lands through PRs. tags: v*
    # and workflow_dispatch are unaffected.
    if not (line-is-branch-entry $body "main") {
        $failures = ($failures | append $"($name): push.branches must list `main` \(SPEC-3.40.7 / SPEC-3.40.8\)")
    }
    for retired in ["develop" "feature-*"] {
        if (line-is-branch-entry $body $retired) {
            $failures = ($failures | append $"($name): push.branches must NOT list `($retired)`; main owns :latest and tag refs carry releases \(SPEC-3.40.7 / SPEC-3.40.8 / BUNYIP-1127\)")
        }
    }
    # Mode resolver. The exact Nushell string is pinned; a future rewrite that
    # keeps the behavior but changes the wording must update this guard. The
    # retired develop-push arm is gone, so the marker list no longer includes it.
    for marker in [
        '$event == "push" and $ref_name == "main"'
        '"latest"'
        '"dry-run"'
    ] {
        if not ($body | str contains $marker) {
            $failures = ($failures | append $"($name): mode resolver must carry marker `($marker)` \(SPEC-3.40.7\)")
        }
    }
    # And the retired develop-push arm must NOT reappear.
    if ($body | str contains '$event == "push" and $ref_name == "develop"') {
        $failures = ($failures | append $"($name): mode resolver must NOT carry the retired `push + ref_name == \"develop\"` arm \(SPEC-3.40.7 / BUNYIP-1127\)")
    }

    $failures
}

# Check an e2e trigger file.
#
# kind "push" means e2e.yml (deployed-instance suite): develop only, main is
# retired (BUNYIP-1127) because the suite ran on develop's push against the
# same staging deployment.
#
# kind "pull_request" means e2e-pr.yml (credential-free PR gate): develop AND
# main stay in the trigger list so a PR targeting either branch reaches the
# gate.
def run-e2e-trigger-yml [name: string, body: string, kind: string]: nothing -> list<string> {
    mut failures = []

    if $kind == "push" {
        if not (line-starts-with-head $body "push") {
            $failures = ($failures | append $"($name): `on.push` is missing \(SPEC-3.40.9\)")
        }
        if not (line-is-branch-entry $body "develop") {
            $failures = ($failures | append $"($name): push.branches must list `develop` \(SPEC-3.40.9\)")
        }
        if (line-is-branch-entry $body "main") {
            $failures = ($failures | append $"($name): push.branches must NOT list `main`; the develop push already ran the suite \(SPEC-3.40.9 / BUNYIP-1127\)")
        }
    } else if $kind == "pull_request" {
        if not (line-starts-with-head $body "pull_request") {
            $failures = ($failures | append $"($name): `on.pull_request` is missing \(SPEC-3.40.9\)")
        }
        for branch in [develop main] {
            if not (line-is-branch-entry $body $branch) {
                $failures = ($failures | append $"($name): pull_request.branches must list `($branch)` \(SPEC-3.40.9\)")
            }
        }
    }

    $failures
}

# Check publish-docs.yml triggers only.
def run-publish-docs-yml [body: string]: nothing -> list<string> {
    mut failures = []
    for branch in [develop main] {
        if not (line-is-branch-entry $body $branch) {
            $failures = ($failures | append $"publish-docs.yml: `($branch)` missing from push.branches \(SPEC-3.40.10\)")
        }
    }
    if not (line-starts-with-head $body "push") {
        $failures = ($failures | append "publish-docs.yml: `on.push` is missing \(SPEC-3.40.10\)")
    }
    $failures
}

# The real gate.
def run []: nothing -> int {
    let targets = [
        { name: "check.yml",        path: (workflow-path "check.yml"),        kind: "check" }
        { name: "build-api.yml",    path: (workflow-path "build-api.yml"),    kind: "image" }
        { name: "build-web.yml",    path: (workflow-path "build-web.yml"),    kind: "image" }
        { name: "e2e.yml",          path: (workflow-path "e2e.yml"),          kind: "e2e-push" }
        { name: "e2e-pr.yml",       path: (workflow-path "e2e-pr.yml"),       kind: "e2e-pr" }
        { name: "publish-docs.yml", path: (workflow-path "publish-docs.yml"), kind: "publish-docs" }
    ]

    mut failures = []

    for t in $targets {
        if not ($t.path | path exists) {
            print --stderr $"FAIL: ($t.path): expected workflow file is missing"
            return 2
        }
        let body = (open --raw $t.path | decode utf8)
        let new = if $t.kind == "check" {
            run-check-yml $body
        } else if $t.kind == "image" {
            run-image-build-yml $t.name $body
        } else if $t.kind == "e2e-push" {
            run-e2e-trigger-yml $t.name $body "push"
        } else if $t.kind == "e2e-pr" {
            run-e2e-trigger-yml $t.name $body "pull_request"
        } else {
            run-publish-docs-yml $body
        }
        $failures = ($failures | append $new)
    }

    if ($failures | is-not-empty) {
        for f in $failures {
            print --stderr $"FAIL: ($f)"
        }
        print --stderr $"check-develop-model: ($failures | length) failure\(s)"
        return 1
    }

    print $"check-develop-model: develop branch model shape is intact across ($targets | length) workflows"
    return 0
}

# Self-test: build a negative fixture in a temp workflow dir, point the checks
# at it, assert they fail. Returns 0 when the negative fixture failed as
# expected, 2 if it passed (the guard has stopped catching the regression).
def self-test []: nothing -> int {
    let tmp = (mktemp --tmpdir --directory)
    let dir = ([$tmp ".forgejo" "workflows"] | path join)
    mkdir $dir

    # A deliberately broken check.yml: triggers on `main` only, no `check:` or
    # `check-full:` job split, no concurrency rule, no dependency-scan.
    let bad = $"on:\n  push:\n    branches:\n      - main\n  pull_request:\n    branches:\n      - main\n\njobs:\n  cargo:\n    runs-on: whatever\n"
    $bad | save --force ([$dir "check.yml"] | path join)

    # For the other targets, write an empty minimal file so their checks also fail.
    for name in [build-api.yml build-web.yml e2e.yml e2e-pr.yml publish-docs.yml] {
        "---\n" | save --force ([$dir $name] | path join)
    }

    cd $tmp
    let result = (^nu ([$env.FILE_PWD "check-develop-model.nu"] | path join) | complete)
    cd -

    rm --recursive $tmp

    if $result.exit_code == 1 {
        print "check-develop-model: self-test passed (negative fixture fails as expected)"
        return 0
    }
    print --stderr $"FAIL: self-test produced exit code ($result.exit_code); the guard must fail a broken fixture"
    return 2
}

def main [--self-test] {
    let code = if $self_test { self-test } else { run }
    exit $code
}
