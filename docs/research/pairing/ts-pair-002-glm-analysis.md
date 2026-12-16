I'll research this systematically. First, let me verify current tool versions, licenses, and maintenance status via the GitHub API, and look into the Osmedeus v5 specifics.
Good first pass — Osmedeus v5's `workflow validate/lint` is confirmed, and I have current versions for most tools. The `osmedeus/osmedeus` repo returned 404; the docs import path points at `j3ssie/osmedeus/v5`, so let me resolve the upstream repo state, plus a few remaining verification points.
All verification done. Here's the full deliverable.

---

# Gate plan for the Osmedeus v5 fork — verified 2026‑12‑16

## 0. Tool state (all verified today via GitHub API / vendor docs)

| Tool | Latest | Released | License | Status |
|---|---|---|---|---|
| staticcheck (dominikh/go-tools) | **2026.2.2** | 2026‑10‑12 | MIT | active; patch releases are FP-fix trains (2026.2.2 is one); supports current toolchain export data |
| golangci-lint | **v2.16.0** | 2026‑12‑09 | GPL‑3.0 | very active; v2 config line stable since early 2025 |
| govulncheck (golang/vuln) | **v1.1.4** | 2025‑01‑13 | BSD‑3‑Clause | repo pushed 2026‑12‑10 — maintained, releases infrequent |
| gosec (securego) | **v2.30.0** | 2026‑10‑23 | Apache‑2.0 | active |
| semgrep CE | **v1.189.0** | 2026‑12‑09 | LGPL‑2.1 (engine); rules = Semgrep Rules License v1.0 | active, but CE does intra-file analysis only; cross-file/taint is the paid tier |
| shellcheck | **v0.12.0** | 2026‑12‑03 | GPL‑3.0 | active (fresh release this month) |
| shfmt (mvdan/sh) | v3.15.0 | 2026‑12‑01 | BSD‑3‑Clause | active |
| actionlint | v1.7.12 | 2026‑03‑30 | MIT | active (precedent class) |
| zizmor | v1.33.1 | 2026‑11‑22 | MIT | very active (precedent class) |
| check-jsonschema | 0.40.0 | 2026‑11‑28 | Apache‑2.0 | active |
| **Osmedeus upstream** | **v5.1.4** (j3ssie/osmedeus) | 2026‑11‑21 | MIT | active; note `osmedeus/osmedeus` 404s — canonical repo is `j3ssie/osmedeus` |

## 1. One upstream fact that changes the whole plan

**The "registries" are in-tree seams.** Upstream's own extension docs (custom runners, custom step types, CLI commands, functions) all require editing `internal/core/types.go`, registering in the dispatcher/plugin registry, and adding validation in `internal/parser/validator.go`. So on this fork, "extension via registry" means **new files under your own directories + one-line registrations in upstream files**. Two consequences:

- A separate Go module is **not viable** for runner/step extensions — those types live in `internal/`, importable only from inside the module.
- The most important gate isn't a linter at all — it's a gate that **enforces the patch-lean policy itself**.

Second fact: upstream v5 ships `osmedeus workflow validate` and `workflow lint` with a CI mode (`--check` exit codes, `--format json|github`, `--severity`, `--disable`, `--fail-fast`) and rules: `missing-required-field`, `duplicate-step-name`, `empty-step`, `unused-variable` (info), `undefined-variable` (**exists but disabled by default** — builtin variable set not fully modeled), `invalid-goto`, `invalid-depends-on`, `circular-dependency`. Kinds: `module`/`flow`/`fragment` (with `includes`/`extends`/`override`). Step types: bash, function, foreach, parallel-steps, remote-bash, http, llm, agent. **Don't hand-roll structural checks that duplicate this — your custom YAML checks should only add security/policy rules upstream doesn't have.**

---

## (a) Prioritized gate list

| # | Gate | Tool (pinned) | Scope | Cost* | FP burden on upstream |
|---|---|---|---|---|---|
| P0‑1 | **Seam gate** (patch-lean enforcement) | git + 10‑line script | whole tree | ~1 s | zero |
| P0‑2 | `go build ./...` + `go vet ./...` | Go toolchain | whole tree | ~1–2 min cold, ~20 s warm (est.) | zero (already green) |
| P1‑3 | Strict lint | golangci-lint v2.16.0 | **desk dirs only** | <1 min even cold (est.) | zero (not run there) |
| P1‑4 | Desk tests + **fuzz seed-corpus regression** | `go test` | desk pkgs | seconds | zero |
| P2‑5 | **Workflow gate**: `workflow lint --check` + JSON Schema + custom template-safety checks | osmedeus + check-jsonschema 0.40.0 + in-fork checker | desk YAML only | seconds | zero |
| P2‑6 | shellcheck | shellcheck v0.12.0 | owned `.sh` + scripts extracted from desk YAML | ms–s | zero |
| P3‑7 | govulncheck, weekly | govulncheck v1.1.4 + pinned DB | whole tree | 1–3 min + snapshot (est.) | findings on upstream deps — advisory only |
| P3‑8 | gosec (optional), monthly | v2.30.0 inside golangci config | desk dirs only | seconds | zero (scoped) |

*Costs on ~50k LOC / ~2–6k LOC of desk code are **estimates**, not measurements.

### P0‑1 — Seam gate (new; enforces the house policy)

```sh
# fail if any tracked upstream file is modified beyond the seam allowlist
git diff --name-only "$UPSTREAM_PIN" --diff-filter=MR \
  | grep -v -x -F -f gate/seam-allowlist.txt && exit 1
# fail if any new .go file lives outside desk roots
git diff --name-only --diff-filter=A "$UPSTREAM_PIN" -- '*.go' \
  | grep -v '^internal/desk/' && exit 1
```
`UPSTREAM_PIN` (e.g. `v5.1.4`) and the allowlist (ideally just dispatcher registration lines + `types.go` constants + CLI `init()`) live in the desk ledger. This is the gate that keeps merges cheap; everything else is hygiene.

### P1‑3 — golangci-lint, one strict config, desk paths only

Config philosophy for forks: **never one tree-wide config with carve-outs** — path regexes rot and upstream keeps failing noisily. Run strict config against explicit desk directories; don't lint upstream at all (build+vet already cover it, and it's not yours to churn).

```yaml
# gate/.golangci.desk.yaml
version: "2"
linters:
  default: none
  enable: [govet, staticcheck, errcheck, revive]
  settings:
    staticcheck:
      checks: ["all", "-ST*", "-QF*"]   # SA + S + U1000; drop stylecheck/quickfix noise
    revive:
      rules: [exported, var-naming, error-strings, blank-imports]
  exclusions:
    rules:
      - path: _test\.go
        linters: [errcheck]
formatters:
  enable: [gofumpt]
output:
  formats:
    text: { path: stdout }
    # sarif: { path: desk.sarif }   # only if you wire a SARIF consumer
```
```sh
golangci-lint run -c gate/.golangci.desk.yaml ./internal/desk/...
```

Notes: staticcheck classes for a fork — **SA\* + U1000 always, S1\* yes on your code, ST\*/QF\* off** (style and editor-only quickfixes are pure churn on security glue). Determinism is a function of pinning: staticcheck patch releases exist specifically to fix FPs, so pin exact versions in the ledger. SARIF: deterministic and stable, but pointless without a consumer — a solo desk reads text. If you want the leanest possible rig, plain `staticcheck + go vet + gofumpt -l` covers ~90% of this; golangci-lint is justified as a single driver for errcheck/revive/gosec. Runtime on desk-only paths is trivial either way; tree-wide golangci (3–8 min cold, est.) is exactly the noise you're avoiding.

### P1‑4 — Fuzzing as regression (question 5)

`go test -fuzz` splits into two things:

- **Deterministic gate (blocking):** fuzz targets' **seed corpora run as ordinary tests** under plain `go test` — add `FuzzRenderTemplate`, `FuzzMergeFragment`, `FuzzMarshalParams` on desk packages, commit seeds, done. Seconds of cost, catches panics/hangs in interpolation paths forever.
- **Fuzz sessions (scheduled, non-deterministic):** weekly `go test -run '^$' -fuzz=FuzzRenderTemplate -fuzztime=15m`, findings become new seeds. Never in the commit gate.

This is the highest value-per-minute addition for *your* code — Go-native, no install.

### P2‑5 — Workflow YAML gate (question 7), three layers

1. **Upstream structural:** `osmedeus workflow lint <desk-workflows-dir> --check --severity warning --format json` (keep `unused-variable` at info, non-blocking; try enabling `undefined-variable` on desk files where you control the param surface).
2. **Schema:** JSON Schema (draft 2020‑12) per kind with `additionalProperties: false` on top-level and step objects → catches unapproved/typo'd keys (`command` vs `commands`) that the loader silently drops. Run via pinned check-jsonschema.
3. **Custom security/policy checks** (~150 lines, table-driven Go test in the fork — doubles as test suite):
   - **Template-into-shell interpolation:** flag `{{param}}` adjacent to `$(`, backticks, `eval`, `| sh`, unquoted in `rm`/`mv` contexts in `command(s)`; require quoting convention.
   - **Template-into-JS:** `condition:`/`pre_condition:` are evaluated as JavaScript — a `{{param}}` interpolated there is *code injection into the engine*, not just the shell. Restrict condition interpolation to a trusted allowlist. This one upstream has no rule for at all.
   - Missing `timeout` on bash steps; `sudo`/`curl … | sh` bans; flow→module `params:` override keys must exist in the target module's declared params (cross-file — upstream's disabled `undefined-variable` doesn't cover this).
   - Fragment `includes[].fragment_name` must resolve.

Precedents, verified: **actionlint** v1.7.12 (MIT) does exactly this class — script-injection detection for GitHub Actions' `${{ }}`; **zizmor** v1.33.1 (MIT) is the security-audit variant with template-injection rules; **ansible-lint** is the big precedent for "workflow YAML with embedded shell + severity profiles." No third-party tool knows the osmedeus dialect, so home-grown is correct here — just keep it additive to upstream's linter.

### P2‑6 — shellcheck scope (question 8)

Only shell you own: desk `.sh` files, **plus** scripts extracted from your YAML (`command:` fields written to temp files → `bash -n` then `shellcheck --severity=warning`). Upstream's embedded shell: out of scope — it's their operational code and the FP/noise ratio is terrible. Optional `shfmt -d` on owned files; skip if it generates churn without review value.

### P3‑7 — govulncheck (question 3) — keep, but demote and pin

Real value on upstream's frozen dep tree: moderate. It answers "is a newly published Go vuln reachable from code this fork *runs*," which bumps wouldn't fix anyway. Make it **weekly, advisory, routed to the decision ledger** — the legitimate lever is fork-level `replace`/`exclude` directives in go.mod, which are themselves ledgered divergences to re-validate at each merge. Determinism requires pinning the DB: download `vuln.go.dev/vulndb.zip` to a fixed snapshot, run with `-db file://…`. **Critical fail-closed detail (verified):** govulncheck prints "No vulnerabilities found" and exits 0 against an empty or unreadable local DB — the wrapper must validate `index/db.json` and `index/modules.json` exist before trusting a clean result. Bonus: `-mode binary` on built release artifacts is cheap deploy hygiene.

### gosec vs semgrep (question 4) — verdicts

- **gosec**: not a standalone gate slot. Inside golangci on desk paths, medium/medium, excluding the classic flood families (G104 unhandled errors; G304 is a *feature* in a security tool that reads operator-supplied paths). Marginal over vet+staticcheck+fuzz; keep it monthly-advisory or drop it guilt-free.
- **semgrep**: no gate slot. CE (LGPL‑2.1 engine) is intra-file only in 2026 — cross-file/taint is the paid tier — which is exactly the analysis a template-engine-heavy codebase needs, so its Go findings will be shallow. Registry rules carry the Semgrep Rules License (fine for internal use, restricts redistribution — relevant if you ever publish the fork's gate bundle). Keep the binary as an ad-hoc hunt tool with a locally pinned rules dir (registry drift breaks determinism otherwise). For the YAML dialect it adds nothing over your P2‑5 checker.

---

## (b) Dev-machine additions (Fedora 43, question 9)

**Policy: user-space pinned installs; dnf only as a fallback for shellcheck.** None of the Go lint tools are in Fedora repos, and dnf-frozen versions drift across release upgrades — exactly the nondeterminism you're excluding. Concretely:

1. A `desk-gates` directory (in your infra, not the fork) containing:
   - `go.mod` with Go 1.24+ **`tool` directives**: `go get -tool honnef.co/go/tools/cmd/staticcheck@2026.2.2`, `golang.org/x/vuln/cmd/govulncheck@v1.1.4`, (`github.com/securego/gosec/v2@v2.30.0` optional) → `go install tool` reproduces all Go-native gates from one file.
   - **golangci-lint v2.16.0 as a checksum-pinned release binary** — upstream explicitly discourages `go install` builds (different build metadata); never `@latest`.
   - shellcheck v0.12.0: dnf is acceptable if you accept the distro freeze; a pinned binary is more consistent with everything else.
   - `uv tool install check-jsonschema==0.40.0` for the schema gate.
2. `make gate-upstream` / `gate-desk` / `gate-workflow` / `gate-shell` / `gate-advisory` entrypoints so dev runs exactly what any future CI runs.
3. Weekly cron: refresh vulndb snapshot to a fixed path (+ integrity check per P3‑7).
4. Ledger: pins, `UPSTREAM_PIN`, seam allowlist. Nothing installed ad hoc.

Skip: dnf COPR roulette for golangci-lint, mise/asdf (one machine — a bootstrap script is more deterministic than a version-manager layer), semgrep unless a hunt needs it.

---

## (c) The three weakest points of this plan

1. **The seam gate guards a policy the extension model only partially permits.** Upstream's documented extension recipes *require* editing `internal/core/types.go`, the dispatcher registration, and `internal/parser/validator.go`. So "zero in-tree patches" is really "additive files + a handful of unavoidable seam edits" — and upstream refactoring those exact files concentrates merge pain precisely where you must touch. The allowlist keeps it honest but doesn't reduce the conflict surface; if upstream starts churning the dispatcher, the policy needs renegotiation (e.g., accepting a ledgered patch) rather than more gating.

2. **The workflow schema is hand-built against a dialect whose source of truth is upstream's Go structs — and the docs are demonstrably inconsistent** (module path appears as `github.com/osmedeus/osmedeus-ng` in one extension page and `github.com/j3ssie/osmedeus` in another; `undefined-variable` is disabled upstream precisely because builtin variables aren't fully modeled). A schema stricter/looser than the real structs produces false reds on upstream-new keys and false greens on loader-rejected configs. Mitigation worth the effort: generate the schema from upstream's structs by reflection inside a fork test (marshal zero-valued structs, diff keys), re-verified at every upstream merge — drift then fails a gate instead of silently lying.

3. **govulncheck on a rarely-bumped tree is an advisory with no lever, plus a silent-failure mode.** Findings are mostly unactionable without fork-level `replace` directives (themselves ledgered divergence to re-validate every merge) — the realistic failure is alert fatigue where the weekly report gets ignored, worse than not running it. And per §P3‑7, an empty/corrupt local DB yields a confident green. If the weekly triage cost ever exceeds its value, kill the gate and keep only `-mode binary` on release artifacts.

**Label notes:** versions/licenses/dates verified against GitHub API and vendor docs today (2026‑12‑16); runtime costs and FP counts are engineering estimates for a ~50k‑LOC tree, not measurements; Osmedeus YAML semantics are from the live v5 docs (docs.osmedeus.org), not from running the binary — validate one desk workflow against `workflow lint --format json` before building the custom checks on top of it.
