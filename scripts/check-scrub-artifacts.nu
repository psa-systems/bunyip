#!/usr/bin/env nu

# PSTD-1.2.5 tracker-ref scrub artifact gate.
#
# A prior scripted pass stripped every `KEY-<N>` token from tracked source
# and prose. Where a token was the sole content of a parenthetical list
# item, stripping it left a dangling comma right before the closing paren:
# commit `3448f90e` fixed the equivalent class in Nushell string literals
# (caught because nu refused to parse the result), but nothing caught the
# same class in prose, where there is no parser to fail. This gate fails on
# `,)` or `,);` outside a fenced code block or an inline code span, in any
# tracked Markdown file or in a `justfile` comment line, so a future scrub
# pass that double-duty-strips a token this way cannot reintroduce it
# silently. A bare `()` is deliberately NOT flagged: it is common,
# legitimate markdown (a code span that is itself the parenthetical's only
# content, e.g. "(`foo.rs`)" strips to "()"), so it carries no signal here.
#
# Usage:
#   scripts/check-scrub-artifacts.nu
#   scripts/check-scrub-artifacts.nu --self-test

# Strips fenced code blocks (```...```) and inline code spans (`...`) from a
# block of prose, replacing each with nothing, so punctuation inside code
# (a real `()` call, a Rust trailing-comma tuple) never trips the gate.
def strip-code [text: string]: nothing -> string {
    let no_fences = ($text | str replace --all --regex '(?s)```.*?```' '')
    ($no_fences | str replace --all --regex '`[^`]*`' '')
}

def scan-prose [path: string, prose: string]: nothing -> list<string> {
    $prose
    | lines
    | enumerate
    | each {|row|
        mut hits = []
        if ($row.item | str contains ',)') {
            $hits = ($hits | append $"($path):($row.index + 1): dangling comma before a closing paren - the scrub likely removed the token that was there")
        }
        $hits
    }
    | flatten
}

def check-markdown [path: string]: nothing -> list<string> {
    let content = (open --raw $path | decode utf-8)
    scan-prose $path (strip-code $content)
}

def check-justfile [path: string]: nothing -> list<string> {
    let content = (open --raw $path | decode utf-8)
    let comment_prose = (
        $content
        | lines
        | each {|line|
            if ($line | str trim | str starts-with '#') {
                ($line | str replace --regex '^\s*#' '')
            } else {
                ''
            }
        }
        | str join "\n"
    )
    scan-prose $path (strip-code $comment_prose)
}

def self-test []: nothing -> nothing {
    let dir = (mktemp --directory --tmpdir)

    let clean_md = $"($dir)/clean.md"
    "This cites `src/lib.rs` (see the module docs) and calls `foo()` in a code span." | save --force $clean_md
    let clean_hits = (check-markdown $clean_md)

    let dirty_md = $"($dir)/dirty.md"
    "This cites `src/lib.rs`,) with a dangling comma." | save --force $dirty_md
    let dirty_hits = (check-markdown $dirty_md)

    let clean_just = $"($dir)/justfile.clean"
    "# fine and code below\nfoo := bar()\n" | save --force $clean_just
    let clean_just_hits = (check-justfile $clean_just)

    let dirty_just = $"($dir)/justfile.dirty"
    "# a shorter prefix, not just a duplicate (see above,).\nfoo := bar()\n" | save --force $dirty_just
    let dirty_just_hits = (check-justfile $dirty_just)

    rm --recursive $dir

    mut ok = true
    if ($clean_hits | is-not-empty) {
        print --stderr $"self-test FAILED: gate flags clean markdown: ($clean_hits | to nuon)"
        $ok = false
    } else {
        print "self-test ok: gate leaves clean markdown alone"
    }
    if ($dirty_hits | is-empty) {
        print --stderr "self-test FAILED: gate misses a dangling comma in markdown"
        $ok = false
    } else {
        print "self-test ok: gate catches a dangling comma in markdown"
    }
    if ($clean_just_hits | is-not-empty) {
        print --stderr $"self-test FAILED: gate flags clean justfile code and comments: ($clean_just_hits | to nuon)"
        $ok = false
    } else {
        print "self-test ok: gate leaves clean justfile code and comments alone"
    }
    if ($dirty_just_hits | is-empty) {
        print --stderr "self-test FAILED: gate misses a dangling comma in a justfile comment"
        $ok = false
    } else {
        print "self-test ok: gate catches a dangling comma in a justfile comment"
    }
    if not $ok { exit 1 }
}

def main [
    --self-test # prove the gate catches a dangling comma before a closing paren and leaves real code alone, then exit
]: nothing -> nothing {
    if $self_test {
        self-test
        return
    }

    let files = (^git ls-files | lines)
    if ($files | is-empty) {
        print --stderr "error: git ls-files returned no tracked files - the gate cannot prove the tree is clean."
        exit 1
    }

    let md_files = ($files | where {|f| ($f | path type) == "file" and ($f | str ends-with '.md') })
    let justfiles = ($files | where {|f| ($f | path type) == "file" and (($f | path basename) == "justfile") })

    let problems = (
        ($md_files | each {|f| check-markdown $f })
        | append ($justfiles | each {|f| check-justfile $f })
        | flatten
    )

    if ($problems | is-not-empty) {
        for p in $problems { print --stderr $"error: ($p)" }
        let count = ($problems | length)
        print --stderr ""
        print --stderr $"($count) scrub-artifact occurrence\(s\) found across Markdown files and the justfile."
        print --stderr "Fix forward with real prose: the removed tracker reference is simply omitted, never a gap."
        exit 1
    }

    print $"check-scrub-artifacts: ($md_files | length) Markdown files and ($justfiles | length) justfile\(s\) checked, no dangling comma before a closing paren found"
}
