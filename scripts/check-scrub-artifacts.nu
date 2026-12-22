#!/usr/bin/env nu

# PSTD-1.2.5 tracker-ref scrub artifact gate.
#
# A prior scripted pass stripped every `KEY-<N>` token from tracked source
# and prose. A token removal can leave dangling prose in more than one
# shape, and this gate fails on any of them, outside a fenced code block or
# an inline code span, in any tracked Markdown file, in a `justfile`
# comment line, in a `.js`/`.ts` comment, or in a `.forgejo/workflows/*.yml`
# comment:
#
# - a dangling comma right before the closing paren (`,)` or `,);`):
#   commit `3448f90e` fixed the equivalent class in Nushell string literals
#   (caught because nu refused to parse the result), but nothing caught the
#   same class in prose, where there is no parser to fail.
# - a bare preposition this scrub is known to leave stranded (`see`, `per`,
#   `tracked in`) immediately before `;`, `)`, or end of line, with the
#   token that followed it gone.
# - a comment line reduced to nothing but trailing punctuation (`#.`,
#   `//.`), with everything after the token gone too.
#
# A bare `()` is deliberately NOT flagged: it is common, legitimate
# markdown (a code span that is itself the parenthetical's only content,
# e.g. "(`foo.rs`)" strips to "()"), so it carries no signal here.
#
# Usage:
#   scripts/check-scrub-artifacts.nu
#   scripts/check-scrub-artifacts.nu --self-test

# Blanks every line inside a fenced code block (```...```), keeping the line
# count intact so reported line numbers stay accurate.
def strip-fenced-lines [text: string]: nothing -> string {
    mut out = []
    mut in_fence = false
    for line in ($text | lines) {
        if ($line | str trim | str starts-with '```') {
            $in_fence = (not $in_fence)
            $out = ($out | append '')
        } else if $in_fence {
            $out = ($out | append '')
        } else {
            $out = ($out | append $line)
        }
    }
    $out | str join "\n"
}

# Strips fenced code blocks (```...```) and inline code spans (`...`) from a
# block of prose, replacing each with nothing, so punctuation inside code
# (a real `()` call, a Rust trailing-comma tuple) never trips the gate. An
# inline code span is matched within a single line only: letting it span
# newlines (as a naive `[^`]*` does across an unpaired backtick elsewhere in
# the file) silently swallows whole lines and puts every line number
# reported after it out of sync.
def strip-code [text: string]: nothing -> string {
    let no_fences = (strip-fenced-lines $text)
    ($no_fences | str replace --all --regex '`[^`\n]*`' '')
}

# `raw_prose` is the comment/prose text BEFORE code stripping: it still has
# its backticks, so a legitimate sentence that is nothing but inline code
# plus trailing punctuation (e.g. "`cancel-in-progress: true`." in Markdown,
# or "`just e2e --headed`." in a justfile comment) is correctly NOT bare
# punctuation, and a legitimate "(see `docs/providers.md`)" / "(per
# `foo.rs`)" code reference is correctly NOT a stranded preposition, because
# the code span still separates the word from the punctuation that follows
# it. `stripped_prose` is the same text with fenced blocks and inline code
# spans blanked out, which is what the dangling-comma check needs so real
# code (`foo(a,)`) never trips it. Both are line-aligned with each other and
# with the file.
def scan-prose [path: string, stripped_prose: string, raw_prose: string]: nothing -> list<string> {
    let stripped_lines = ($stripped_prose | lines)
    let raw_lines = ($raw_prose | lines)
    (0..<($stripped_lines | length))
    | each {|i|
        mut hits = []
        let stripped_line = ($stripped_lines | get $i)
        let raw_line = ($raw_lines | get $i)
        if ($stripped_line | str contains ',)') {
            $hits = ($hits | append $"($path):($i + 1): dangling comma before a closing paren - the scrub likely removed the token that was there")
        }
        if ($raw_line =~ '(?i)\b(?:see|per|tracked\s+in)\b(?:\.\s*$|\s*(?:;|\)))') {
            $hits = ($hits | append $"($path):($i + 1): bare preposition stranded before `;`, `)`, or end of line - the scrub likely removed the token that followed it")
        }
        let trimmed = ($raw_line | str trim)
        if ($trimmed != '') and ($trimmed =~ '^[\.\,\;\:\!\?]+$') {
            $hits = ($hits | append $"($path):($i + 1): comment line reduced to bare punctuation - the scrub likely removed everything after it")
        }
        $hits
    }
    | flatten
}

def check-markdown [path: string]: nothing -> list<string> {
    let content = (open --raw $path | decode utf-8)
    scan-prose $path (strip-code $content) $content
}

# Keeps only the comment portion of each line and preserves line numbers by
# emitting an empty string for non-comment lines. The leading `#` is stripped
# so a false positive like `#,)` in code is not matched (the actual gate
# scans the comment prose).
def hash-comment-prose [content: string]: nothing -> string {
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
}

def check-justfile [path: string]: nothing -> list<string> {
    let content = (open --raw $path | decode utf-8)
    let comment_prose = (hash-comment-prose $content)
    scan-prose $path (strip-code $comment_prose) $comment_prose
}

def check-workflow-yml [path: string]: nothing -> list<string> {
    let content = (open --raw $path | decode utf-8)
    let comment_prose = (hash-comment-prose $content)
    scan-prose $path (strip-code $comment_prose) $comment_prose
}

# For a JS/TS file, keep the comment portion of each line so line numbers
# survive: a `//` line becomes the text after `//`, a `/* ... */` block
# keeps its lines intact (stripping the markers), and everything else is
# emitted as an empty string. The gate then scans only prose, not code.
def cstyle-comment-prose [content: string]: nothing -> string {
    mut out = []
    mut in_block = false
    for line in ($content | lines) {
        let trimmed = ($line | str trim)
        if $in_block {
            if ($line | str contains '*/') {
                $in_block = false
                let before = ($line | str replace --regex '\*/.*$' '')
                $out = ($out | append ($before | str replace --regex '^\s*\*?' ''))
            } else {
                $out = ($out | append ($line | str replace --regex '^\s*\*?' ''))
            }
        } else if ($trimmed | str starts-with '//') {
            $out = ($out | append ($line | str replace --regex '^\s*//' ''))
        } else if ($line | str contains '/*') {
            if ($line | str contains '*/') {
                let inside = ($line | str replace --regex '^.*?/\*' '' | str replace --regex '\*/.*$' '')
                $out = ($out | append $inside)
            } else {
                $in_block = true
                let after = ($line | str replace --regex '^.*?/\*' '')
                $out = ($out | append $after)
            }
        } else {
            $out = ($out | append '')
        }
    }
    $out | str join "\n"
}

def check-cstyle [path: string]: nothing -> list<string> {
    let content = (open --raw $path | decode utf-8)
    let comment_prose = (cstyle-comment-prose $content)
    scan-prose $path (strip-code $comment_prose) $comment_prose
}

def self-test []: nothing -> nothing {
    let dir = (mktemp --directory --tmpdir)

    let clean_md = $"($dir)/clean.md"
    "This cites `src/lib.rs` (see the module docs), configured per the policy, boot classification (per `docs/providers.md`), a code reference (see `justfile`), and calls `foo()` in a code span." | save --force $clean_md
    let clean_hits = (check-markdown $clean_md)

    let dirty_md = $"($dir)/dirty.md"
    "This cites `src/lib.rs`,) with a dangling comma." | save --force $dirty_md
    let dirty_hits = (check-markdown $dirty_md)

    let dirty_preposition_md = $"($dir)/dirty-preposition.md"
    "The cookie scoping is wrong (vs the OP host); see." | save --force $dirty_preposition_md
    let dirty_preposition_hits = (check-markdown $dirty_preposition_md)

    let dirty_preposition_paren_md = $"($dir)/dirty-preposition-paren.md"
    "a dedicated mailbox once it can be created; tracked in) receives the mail" | save --force $dirty_preposition_paren_md
    let dirty_preposition_paren_hits = (check-markdown $dirty_preposition_paren_md)

    # A hard-wrapped sentence that merely happens to break the physical line
    # right after "per" (the prose continues on the next line) must NOT trip
    # the gate: there is no `;`, `)`, or sentence-ending period here, only a
    # word-wrap boundary.
    let clean_wrap_md = $"($dir)/clean-wrap.md"
    "builds the changelog with `git log --oneline --first-parent` (one line per\nmerged PR, not one per branch commit)." | save --force $clean_wrap_md
    let clean_wrap_hits = (check-markdown $clean_wrap_md)

    let dirty_blank_comment_just = $"($dir)/justfile.dirty-blank"
    "# a shorter prefix, not just a duplicate.\n#.\nfoo := bar()\n" | save --force $dirty_blank_comment_just
    let dirty_blank_comment_hits = (check-justfile $dirty_blank_comment_just)

    let clean_just = $"($dir)/justfile.clean"
    "# fine and code below\nfoo := bar()\n" | save --force $clean_just
    let clean_just_hits = (check-justfile $clean_just)

    let dirty_just = $"($dir)/justfile.dirty"
    "# a shorter prefix, not just a duplicate (see above,).\nfoo := bar()\n" | save --force $dirty_just
    let dirty_just_hits = (check-justfile $dirty_just)

    let clean_yml = $"($dir)/clean.yml"
    "# fine comment\nrun: echo (hello)\n" | save --force $clean_yml
    let clean_yml_hits = (check-workflow-yml $clean_yml)

    let dirty_yml = $"($dir)/dirty.yml"
    "# the workflow note (see context,) end\nrun: echo ok\n" | save --force $dirty_yml
    let dirty_yml_hits = (check-workflow-yml $dirty_yml)

    let clean_js = $"($dir)/clean.js"
    "// fine comment with a real call foo()\nvar x = 1;\n/* block comment (ok) */\nvar y = 2;\n" | save --force $clean_js
    let clean_js_hits = (check-cstyle $clean_js)

    let dirty_js = $"($dir)/dirty.js"
    "// trailing comma artifact (admin deactivate, role change,). Redirect\nvar x = 1;\n" | save --force $dirty_js
    let dirty_js_hits = (check-cstyle $dirty_js)

    let dirty_ts = $"($dir)/dirty.ts"
    "function f() {\n  /* broke a reference (see src,) here */\n}\n" | save --force $dirty_ts
    let dirty_ts_hits = (check-cstyle $dirty_ts)

    # Code lines that happen to contain `,)` inside a string or tuple must NOT trip.
    let code_only_ts = $"($dir)/code.ts"
    "const arr = foo(a, b,);\nconst s = \"(x,)\";\n" | save --force $code_only_ts
    let code_only_hits = (check-cstyle $code_only_ts)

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

    if ($dirty_preposition_hits | is-empty) {
        print --stderr "self-test FAILED: gate misses a stranded preposition before end of line in markdown"
        $ok = false
    } else {
        print "self-test ok: gate catches a stranded preposition before end of line in markdown"
    }

    if ($dirty_preposition_paren_hits | is-empty) {
        print --stderr "self-test FAILED: gate misses a stranded preposition before a closing paren in markdown"
        $ok = false
    } else {
        print "self-test ok: gate catches a stranded preposition before a closing paren in markdown"
    }

    if ($clean_wrap_hits | is-not-empty) {
        print --stderr $"self-test FAILED: gate flags a hard-wrapped line break after \"per\": ($clean_wrap_hits | to nuon)"
        $ok = false
    } else {
        print "self-test ok: gate leaves a hard-wrapped line break after \"per\" alone"
    }

    if ($dirty_blank_comment_hits | is-empty) {
        print --stderr "self-test FAILED: gate misses a justfile comment line reduced to bare punctuation"
        $ok = false
    } else {
        print "self-test ok: gate catches a justfile comment line reduced to bare punctuation"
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

    if ($clean_yml_hits | is-not-empty) {
        print --stderr $"self-test FAILED: gate flags clean workflow yml code and comments: ($clean_yml_hits | to nuon)"
        $ok = false
    } else {
        print "self-test ok: gate leaves clean workflow yml alone"
    }
    if ($dirty_yml_hits | is-empty) {
        print --stderr "self-test FAILED: gate misses a dangling comma in a workflow yml comment"
        $ok = false
    } else {
        print "self-test ok: gate catches a dangling comma in a workflow yml comment"
    }

    if ($clean_js_hits | is-not-empty) {
        print --stderr $"self-test FAILED: gate flags clean js code and comments: ($clean_js_hits | to nuon)"
        $ok = false
    } else {
        print "self-test ok: gate leaves clean js code and comments alone"
    }
    if ($dirty_js_hits | is-empty) {
        print --stderr "self-test FAILED: gate misses a dangling comma in a js // comment"
        $ok = false
    } else {
        print "self-test ok: gate catches a dangling comma in a js // comment"
    }
    if ($dirty_ts_hits | is-empty) {
        print --stderr "self-test FAILED: gate misses a dangling comma in a ts /* */ block comment"
        $ok = false
    } else {
        print "self-test ok: gate catches a dangling comma in a ts /* */ block comment"
    }
    if ($code_only_hits | is-not-empty) {
        print --stderr $"self-test FAILED: gate flags ,) inside ts code (strings or trailing commas) rather than comments: ($code_only_hits | to nuon)"
        $ok = false
    } else {
        print "self-test ok: gate ignores ,) inside ts code"
    }

    if not $ok { exit 1 }
}

def main [
    --self-test # prove the gate catches a dangling comma, a stranded preposition, and a bare-punctuation comment line, and leaves real code alone, then exit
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
    let js_ts_files = ($files | where {|f| ($f | path type) == "file" and (($f | str ends-with '.js') or ($f | str ends-with '.ts')) and not ($f | str starts-with 'node_modules/') and not ($f | str contains '/node_modules/') })
    let workflow_yml_files = ($files | where {|f| ($f | path type) == "file" and ($f | str starts-with '.forgejo/workflows/') and (($f | str ends-with '.yml') or ($f | str ends-with '.yaml')) })

    let problems = (
        ($md_files | each {|f| check-markdown $f })
        | append ($justfiles | each {|f| check-justfile $f })
        | append ($js_ts_files | each {|f| check-cstyle $f })
        | append ($workflow_yml_files | each {|f| check-workflow-yml $f })
        | flatten
    )

    if ($problems | is-not-empty) {
        for p in $problems { print --stderr $"error: ($p)" }
        let count = ($problems | length)
        print --stderr ""
        print --stderr $"($count) scrub-artifact occurrence\(s\) found."
        print --stderr "Fix forward with real prose: the removed tracker reference is simply omitted, never a gap."
        exit 1
    }

    print $"check-scrub-artifacts: ($md_files | length) Markdown, ($justfiles | length) justfile, ($js_ts_files | length) JS/TS and ($workflow_yml_files | length) workflow YAML file\(s\) checked, no dangling comma, stranded preposition, or bare-punctuation artifact found"
}
