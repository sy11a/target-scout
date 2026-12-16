# Upstream patch ledger

Every in-tree change to upstream (j3ssie/osmedeus) files lands here, one entry per
patch: file, what changed, why, whether it is an upstream-PR candidate. Prefer zero
entries: new files and documented extension points (custom runners, step executors,
functions, CLI) over editing upstream files (D7).

The `Budget` column bounds the changed-line count per file (enforced by
`gatekit seam --pin $(cat docs/upstream-pin)`); a row without Budget means 0 — any
change fails the gate.

| # | File | Change | Reason | Upstream PR? | Budget |
|---|------|--------|--------|--------------|--------|
| 1 | AGENTS.md | upstream symlink replaced by the sy11a constitution | fork bootstrap, sanctioned deviation 1 (see below) | no | 100 |
| 2 | CLAUDE.md | upstream 38KB guide replaced by a symlink to AGENTS.md (guide preserved verbatim at CLAUDE-upstream.md) | fork bootstrap, sanctioned deviation 1 (see below) | no | 750 |
| 3 | .gitignore | sy11a block appended (docs/handoff, lean-worker runtime dirs) | fork bootstrap, sanctioned deviation 2 (see below) | no | 20 |

<!-- no entries yet; the table above is intentionally empty while our Go diff is zero -->


## Sanctioned fork-bootstrap deviations (2026-12-16)

1. Root `AGENTS.md`: upstream's symlink (→ `CLAUDE.md`) replaced by the sy11a
   constitution; `CLAUDE.md` is now a symlink to `AGENTS.md` (the house convention);
   upstream's guide preserved verbatim at `CLAUDE-upstream.md` (renamed, content
   untouched). On upstream updates that touch their `CLAUDE.md`, merge the change into
   `CLAUDE-upstream.md`; never edit that file's content.
2. `.gitignore`: sy11a additions appended in a marked block at the end
   (`docs/handoff/`). On conflict, re-append our block.
