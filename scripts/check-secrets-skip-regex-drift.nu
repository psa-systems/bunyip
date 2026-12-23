#!/usr/bin/env nu
#
# Check that the kingfisher value regex in `.forgejo/workflows/check.yml` and
# the `secrets_kingfisher_skip_regex` assignment in the root `justfile` are
# byte-for-byte the same. The two are hand-copied today, and the local scan
# running on a different regex than CI is exactly the drift mode the fixture
# rename landing alongside this guard is meant to make permanent.
#
# Exits non-zero with a clear diff when the two disagree. Exits 0 when they
# match or when either file is missing (a report that one of them went away
# belongs to a different check; this one only inspects drift when both
# exist).

def workflow-regex [] {
    let path = ".forgejo/workflows/check.yml"
    if not ($path | path exists) { return null }
    # Match the YAML key, tolerate any amount of whitespace, and strip the
    # surrounding single quotes. The regex itself lives on one line in
    # check.yml, so a one-line grep is enough.
    # The yaml key assignment, not a comment reference. Match the `: '` that
    # only the real assignment line carries.
    let matches = (
        open --raw $path
        | lines
        | each { |l| $l | parse --regex "^\\s*kingfisher_skip_regex:\\s*'(?<v>.*)'\\s*$" }
        | flatten
    )
    if ($matches | is-empty) { return null }
    $matches | get v.0
}

def justfile-regex [] {
    let path = "justfile"
    if not ($path | path exists) { return null }
    let matches = (
        open --raw $path
        | lines
        | each { |l| $l | parse --regex "^\\s*secrets_kingfisher_skip_regex\\s*:=\\s*'(?<v>.*)'\\s*$" }
        | flatten
    )
    if ($matches | is-empty) { return null }
    $matches | get v.0
}

let wf = (workflow-regex)
let jf = (justfile-regex)

if $wf == null {
    print "check-secrets-skip-regex-drift: no `kingfisher_skip_regex` found in .forgejo/workflows/check.yml; skipping"
    exit 0
}
if $jf == null {
    print "check-secrets-skip-regex-drift: no `secrets_kingfisher_skip_regex` found in justfile; skipping"
    exit 0
}

if $wf == $jf {
    print "check-secrets-skip-regex-drift: OK (check.yml and justfile match)"
    exit 0
}

print "check-secrets-skip-regex-drift: FAIL"
print ""
print "  .forgejo/workflows/check.yml kingfisher_skip_regex:"
print $"    ($wf)"
print ""
print "  justfile secrets_kingfisher_skip_regex:"
print $"    ($jf)"
print ""
print "  The local commit-msg scan and CI must use the same skip regex. Copy"
print "  the authoritative value into whichever file is wrong and re-run."
exit 1
