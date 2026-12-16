# Deterministic Python Quality Gates for a Browser-Executor Library — 2026-12

**Desk context:** Python 3.12+ browser-executor library (patchright, curl_cffi, camoufox/"camoucat", browserforge), block classifiers, JSONL bundle writers crossing an untrusted→trusted boundary. Goal: a .NET-grade deterministic gate set (analyzers + architecture tests + coverage floors, writer→tests→review agent loop), wireable as cheap fail-closed CLI gates.

**Method:** all versions/licenses/dates fetched from the PyPI JSON API (`pypi.org/pypi/<name>/json`), npm registry, GitHub Releases API, and official docs on 2026-12-16, unless marked otherwise. Exit-code contracts marked **empirical** were executed on this box on 2026-12-16 via `uvx <tool>@<pinned>` against probe files. Repo-size assumption for runtime estimates: single package, ~15k LOC first-party code, ~120 files, 8-core Linux x86_64. Everything labeled *estimated/inferred* is analysis, not a fetched fact.

---

## Section 0 — Verification table (fetched 2026-12-16)

| Tool | Version | Released | License (exact) | Maintainer | Status (last release) | Py3.12/3.13 | Machine-readable out | Exit-code contract |
|---|---|---|---|---|---|---|---|---|
| ruff | 0.17.7 | 2026-12-10 | `MIT` (PEP 639 license-expression) | Astral | active (days) | yes/yes ( classifiers 3.7–3.15) | json, json-lines, junit, github, gitlab, pylint, rdjson, azure, **sarif** (all verified via `--help` on 0.17.7) | check: 0=clean/fully fixed, 1=violations, 2=abnormal (docs). `--exit-zero` (still 2 on abnormal), `--exit-non-zero-on-fix`. format `--check`: 0=clean, 1=would reformat, 2=abnormal (docs) |
| mypy | 2.5.0 | 2026-12-16 | `MIT` | mypy org (repo now `python/mypy` per PyPI) | active (today) | yes/yes (>=3.10) | `-O json` native JSON (verified empirically); `--junit-xml` | **empirical**: 0=clean, 1=type errors, 2=syntax/fatal |
| pyright (PyPI wrapper) | 1.1.414 | 2026-09-10 | `MIT` | RobertCraigie (wrapper); source Microsoft | wrapper tracks npm | wrapper >=3.7; engine is Node | `--outputjson` (engine native) | engine: 1=errors, 0=clean (verified via basedpyright fork, below; pyright engine behaves identically — inferred) |
| pyright (npm source) | 1.1.414 | published 2026-09-09 (registry.npmjs.org) | MIT | Microsoft | active (3 mo — normal cadence) | n/a (Node) | same | same |
| basedpyright | 1.40.2 | 2026-10-04 | `MIT` (classifier) | detachhead | active (~2.5 mo) | yes/yes (>=3.10) | `--outputjson` (engine native) | **empirical**: 0=clean, 1=errors. PyPI wheel bundles Node — no npm needed |
| ty (Astral) | 1.4.0 | 2026-12-10 | `MIT` (classifier) | Astral | active (days); now on a 1.x line (docs no longer carry a "preview" banner) | yes/yes (>=3.8) | JSON via CLI (docs list `--output-format`; exact flag surface **not exhaustively verified**) | docs: 0=none ≥warning, 1=violations ≥warning, 2=CLI/config/IO, 101=internal, 130=interrupted; `--exit-zero`, `--error-on-warning`, `--exit-zero-on-warning`. **empirical**: 1/0 confirmed |
| bandit | 1.9.4 | 2026-02-25 | `Apache-2.0` | PyCQA | **flag: slow-ish** (1.9.4 is latest; 4 releases in 2025–26, none since Feb 2026) | yes/yes (>=3.10) | json, xml, yaml, csv, html, txt, screen, custom; **sarif only when installed with the `bandit[sarif]` extra** (verified empirically: `-f sarif` is not even a valid choice without the extra) | **empirical**: 1=findings, 2=usage/config error (argparse), 0=clean. `--exit-zero` exists (SYNOPSIS, man page); **the `--exit-zero` pitfall is real and must be banned in gate invocations** |
| semgrep (OSS engine = "Semgrep CE") | 1.189.0 | 2026-12-09 | engine: `LGPL-2.1-or-later` (PEP 639 expression on PyPI; docs: LGPL 2.1). **Rules registry: Semgrep Rules License v1.0 — NOT open source; internal-business-use only** (docs + 2024-12 blog, verified) | Semgrep, Inc. | active (days) | yes/yes (>=3.10) | text, json, sarif, gitlab-sast, gitlab-secrets, junit-xml, emacs, vim (`--*-output=` multi-stream) | **scan defaults to 0 even with findings → gate must pass `--error`** (exit 1 on findings); 2=fatal, 3=invalid target syntax (`--strict`), 4=invalid pattern, 5=bad YAML, 7=invalid rule, 8=invalid language, 13=invalid API key (docs) |
| pip-audit | 2.10.1 | 2026-06-10 | `Apache-2.0` (classifier; README "Apache 2.0") | PyPA (orig. Trail of Bits) | active (~6 mo) | yes/yes (>=3.10) | columns, json, cyclonedx-json, cyclonedx-xml, markdown | **0=no vulns, 1=vulns found; "exit code cannot be suppressed" — there is no `--exit-zero`** (README). Needs network (PyPI JSON API / OSV API / "esms"); pip HTTP cache reuse |
| osv-scanner | **not on PyPI (404)** — Go binary | GitHub: v2.7.1, 2026-11-09 | Apache-2.0 (per repo; LICENSE file **not fetched** — unverified) | Google | active (~5 wk) | n/a (Go) | table, markdown, vertical, html, json, **sarif v2.1.0**, spdx-2-3, cyclonedx-1-4/1-5/1-6/1-7 | docs: 0=clean, 1=vulns, 1–126=result-related errors, 127=general error, **128=no packages found** (fail-closed gotcha for gate design), 129–255=other |
| cyclonedx-py (PyPI name is now **`cyclonedx-bom`**) | 9.0.2 | 2026-12-01 | `Apache-2.0` | OWASP / CycloneDX | active (2 wk). Note: the old `cyclonedx-py` PyPI name dead-ended at 1.0.1 (2024-01-31) — verified | >=3.9,<4 | CycloneDX JSON/XML, spec 1.0–1.7 (**default 1.6**), `--output-reproducible` (uses `SOURCE_DATE_EPOCH` if set), `--validate` on by default | 0=SBOM written; nonzero on error (click convention — inferred) |
| uv | 0.13.16 | 2026-12-16 | `MIT OR Apache-2.0` (PEP 639 expression) | Astral | active (today) | yes/yes (>=3.8) | `--json-output` on most commands (not exhaustively verified) | `uv lock --check` exits nonzero if lock out of date (verified flag semantics via `--help`: "Check if the lockfile is up-to-date"); general uv convention 1=error (inferred) |
| pytest | 9.2.0 | 2026-10-27 | `MIT` (PEP 639) | pytest-dev | active (~7 wk) | yes/yes (>=3.10) | junit-xml (`--junit-xml`), `--result-log`-class plugins | **empirical**: 0=passed, 1=tests failed, 5=no tests collected; 2=interrupted, 3=internal error, 4=usage error (documented convention — **not re-verified this session**) |
| pytest-cov | 7.1.0 | 2026-03-21 | `MIT` (PEP 639) | pytest-dev | **flag: slow-ish** (~9 mo) | yes/yes (>=3.9) | delegates to coverage.py (json/xml) | `--cov-fail-under=MIN` → pytest exits 1 when floor missed (flag verified via `--help`; exit path inferred) |
| coverage.py | 7.18.0 | 2026-11-29 | `Apache-2.0`. **LICENSE.txt fetched in full: plain Apache-2.0, no runtime exception clause.** The historic "GPL with runtime exception" wording belonged to the pre-4.0 licensing era and is **absent** from the current file (verified 2026-12-16) | coveragepy org (nedbat) | active (~2.5 wk) | >=3.11 (3.12/3.13/3.14 classifiers) | `coverage json` (keys: files/meta/totals; totals incl. `percent_covered`), `coverage xml` ( Cobertura) — both verified empirically | **empirical**: `report --fail-under=N` exits **2** when total coverage < N, 0 otherwise |
| hypothesis | 6.177.0 | 2026-12-16 | `MPL-2.0` (PEP 639) | HypothesisWorks (HDF team) | active (today) | >=3.11 (3.12/3.13) | pytest exit codes; `print_blob` seed blob in failures | inherits pytest |
| import-linter | 2.17 | 2026-11-18 | `BSD 2-Clause` (PyPI license field + classifier) | import-linter org | active (~4 wk) | yes/yes (>=3.11) | text report; **no native JSON/SARIF** (verified docs) | **empirical** (`uvx --from import-linter@2.17 lint-imports`): **1=contract violated, 0=clean** |
| tach (gauge) | 0.35.3 | 2026-10-06 | `MIT` (classifier) | Gauge (gauge-sh) | active (~10 wk); **still 0.x — pre-1.0** | yes/yes (>=3.10) | `tach map` emits JSON dependency graph (docs); check output is text | docs: "run like a linter in CI" — nonzero on violations; **exact exit codes not documented — unverified** |
| pre-commit | 4.7.0 | 2026-10-12 | `MIT` | asottile | active (~2 mo) | >=3.11 | hook-dependent | docs: 1=expected error, 3=unexpected error, 130=interrupted; hooks "exit nonzero on failure or modify files" |

### Runtime-dependency typing audit (wheels downloaded & inspected 2026-12-16)

| Package | Version | Released | License | `py.typed` in wheel | Stub files | Gate implication |
|---|---|---|---|---|---|---|
| patchright | 1.64.4 | 2026-11-02 | Apache-2.0 | **YES** (`patchright/py.typed`) | none | strict checking reachable; playwright fork types are decent |
| curl_cffi | 0.17.1 | 2026-12-09 | MIT | **YES** (`curl_cffi/py.typed`) | none | strict-checkable |
| camoufox | 0.5.11 | 2026-12-13 | MIT | **NO** | none | resolves to `Any` in strict mode → containment layer required (repo is now `daijro/camoucat`) |
| browserforge | 1.2.4 | 2026-02-03 | Apache-2.0 | **YES** (`browserforge/py.typed`) | none | strict-checkable; **flag: slow-ish** (~10.5 mo since release) |

`py.typed` verdict: 3 of 4 runtime deps are PEP 561-typed → a strict type gate is feasible; `camoufox` is the single untyped hole and defines the strictness policy (per-module override + typed facade, §3, §a).

---

## Section 1 — Formatting gate: `ruff format --check`

**Determinism guarantees Astral actually publishes** (verified from docs + versioning policy + 0.15/0.9 release posts):

1. **Versioned style epochs, not churn:** the stable style changes only in **minor** releases (versioning policy: "Formatter: the stable style changed" is listed under *minor*-version breaking changes; patch releases change stable style only to prevent invalid syntax/semantic changes/comment loss). Named epochs: 2024 style (0.5.x era), 2025 style stabilized in 0.9.0, **2026 style stabilized in 0.15.0 (2026-02-03)**. A gate pinned to an exact ruff version is bit-for-bit reproducible; the upgrade schedule is the only moving part.
2. **Preview style is quarantined:** unstable formatting ships only under `preview`; promotion to stable happens through minor releases per the versioning policy. `--preview` therefore **breaks gate determinism across upgrades** (§2).
3. **Single style, minimal config:** like Black — only quote-style, indent-style, line-length, line-ending, magic-trailing-comma, docstring-code-format knobs. No layout knobs = no style debates = deterministic diffs.
4. **Pure-function property (design-implied, *not* a published formal guarantee):** for a fixed (input, config, ruff version, `target-version`), output is deterministic and `format` is idempotent. Astral does not print an explicit "we guarantee idempotence" sentence in the fetched pages — treat as strong design property, label **inferred**.
5. **Formatter–linter co-guarantee:** "running the formatter should never introduce new lint errors" when configured compatibly; `ruff format` warns when an incompatible lint rule is enabled.

**Gate pairing:** `ruff format --check` **must** be paired with `ruff check`. Reasons: (a) the formatter does not sort imports — `ruff check --select I --fix` is the documented companion; (b) formatter-integrated lints (Q, COM, W191, E111/E117, ISC, D203/D206/D300) are deliberately *not* the formatter's job; the docs publish an explicit conflict list — those rules must stay unselected or ignored; (c) `ruff check` in the same pinned binary keeps one version knob.

**Exit semantics (docs, verified):** `format --check`: 0 clean / 1 would reformat / 2 abnormal. `format --exit-non-zero-on-format` if you want write-mode gates. `--diff` flag exists (verified via `--help`) for a human-readable gate artifact.

---

## Section 2 — Linting: rule families vs THIS threat model

Threat model: hostile web content flowing into parsers/classifiers; subprocess/eval surfaces; JSONL trust boundary; async browser-executor code.

| Family | Verdict here | Notes |
|---|---|---|
| **F** (pyflakes) | **Mandatory** | undefined names, redefinition, unused imports — baseline correctness |
| **E/W** (pycodestyle) | Partial: select `E4,E7,E9,W6`-style subset; **drop E501** (formatter is best-effort on line length — docs; long hostile-content strings/URLs would false-trip) and drop all whitespace rules the formatter owns | formatter-overlap resolution |
| **S** (flake8-bandit) | **Mandatory — core of this threat model** | S602/S603/S605/S606/S607 (subprocess/shell), S307 eval, S102 exec, S301 pickle, S506 unsafe yaml, S324 weak hashes, S110/S112 try-except-pass/continue. Per docs, `security` is deliberately FP-biased — that's what you want at a trust boundary |
| **B** (bugbear) | **Mandatory** | B006 mutable defaults, B904 `raise from` (exception chains across the JSONL boundary), B909?/abstract cases; the "suspicious" family backbone |
| **T20** (print/debugger) | **Mandatory** | T201/T203 — executors must not print into container stdout logs silently |
| **TID** (tidy-imports) | Select **TID251 (banned-api) + TID252 (relative imports)** | TID251 is your *cheap custom-analyzer substitute*: ban `requests`, `subprocess.run(..., shell=)` wrappers, banned `eval` shims, direct `os.system` |
| **PTH** (pathlib) | **Mandatory** | os-path usage on JSONL bundle paths; deterministic path handling |
| **DTZ** (naive datetimes) | **Mandatory** | bundle timestamps must be tz-aware or the audit trail is ambiguous |
| **ASYNC** | **Mandatory** | ASYNC blocking-call rules (blocking HTTP/open/sleep/subprocess inside `async`) — exactly the executor bug class |
| **TRY + RSE** (exceptions) | Select TRY (300s) + RSE | TRY003 long messages, TRY300/301/302/400/401; B904 complements. (There is no `EXC` prefix in ruff — the question's "EXC" maps to B904/TRY/EM.) |
| **SIM/C90/PERF/FURB/RUF** | Keep | SIM + PERF + FURB hygiene; **C901 with `max-complexity = 10`** on classifiers; RUF includes **RUF100 unused-suppression** (suppression discipline, §3) and RUF012 mutable class defaults |
| **SLF / A / INP / ARG / ERA** | Keep with test relaxations | SLF001 (private access across modules = boundary discipline), A (builtin shadowing — hostile JSON keys like `id`/`type` as locals), INP (implicit namespace scripts), ARG (relax in tests/protocols), ERA (commented-out code — cheap review-hygiene) |
| **preview rules / `--preview`** | **Do not use in gates** | preview enables unstable rules, unstable fixes, unstable *formatter style*; all of it can change or vanish in any release (versioning policy: "we reserve the right to make changes to any behavior gated by the mode"). A gate that moves under you is a false-green/false-red factory |

**Per-file-ignores for tests:** `S101` (assert), `SLF001`, `ARG001/2`, `PLR2004`-class pedantry, `S105/S106` (fake credentials in fixtures), `DTZ` in fixtures, `INP001` for test dirs without `__init__.py`.

**SARIF:** ruff 0.17.7 **emits SARIF natively** — verified from `ruff check --help`: output formats include `sarif` (plus json/junit/github/gitlab/rdjson/azure). The first version that shipped `sarif` was not determined this session (**unverified**); it is present in the current pinned version, which is what matters for the gate.

---

## Section 3 — Type checking and architecture

### mypy 2.5.0 vs pyright 1.1.414 / basedpyright 1.40.2 (2025–26 state)

| Axis | mypy 2.5 | pyright 1.1.414 / basedpyright 1.40.2 |
|---|---|---|
| Determinism | deterministic given same version+env; incremental cache keyed to mypy version (`--skip-version-check` overrides; cache from a different mypy version is **ignored by default** — verified doc text) | deterministic; no cross-version cache reuse problem (no persistent cache needed for a gate; `--outputjson` stable) |
| CI caching caveats | `.mypy_cache` in CI: safe to disable (`--no-incremental`, still *writes* cache unless `--cache-dir=/dev/null` — verified); restoring stale caches across config changes historically causes weirdness → gate policy: **cold run every time** (cost is seconds at this repo size) | no cache needed; parallel workers unnecessary at 15k LOC |
| mypy 2.x changes | local partial types on by default (2.0); native parser default (2.4); **parallel type-checking** `--num-workers` (2.x); `strict` set now includes `--extra-checks` (docs verified) | — |
| Config-as-data | `[tool.mypy]` in pyproject | `[tool.pyright]` in pyproject **or** `pyrightconfig.json` (JSON wins if both present — docs verified) |
| Strictness tiers | `strict` flag = fixed documented set; add `--warn-unreachable`, `--disallow-any-expr` (heavy) | `typeCheckingMode: off/basic/standard/strict` + ~70 per-rule severities incl. `reportUnknown*` — the finest-grained continuum |
| Suppression discipline | `--warn-unused-ignores` + `--warn-redundant-casts` (in `strict`); error-code-scoped `# type: ignore[code]` | `reportUnnecessaryTypeIgnoreComment` (both `# type: ignore` and `# pyright: ignore`), rule-scoped `# pyright: ignore[rule]` |
| Machine-readable | `-O json` (verified) | `--outputjson` (engine-native) |
| CI runtime (15k LOC) | ~8–20 s cold (estimated) | basedpyright ~10–30 s cold / 3–8 s warm (estimated; empirical smoke <2 s on probe) |
| Ecosystem | mypy plugins (pydantic etc.); typeshed integration | no plugins, but bundled typeshed + `useLibraryCodeForTypes` |

**Editor==CI parity:** the pyright family wins structurally — the CLI engine and the VS Code/Pylance-class extension are the same engine (basedpyright ships its own LSP), so what the reviewer-agent sees in the editor is what the gate enforces. mypy's editor story is a different (LSP) code path.

**Primary checker decision: basedpyright 1.40.2, `strict`, in pyproject.** Justification: (1) the threat model is Any-bleed from hostile input — `reportUnknownArgument/Parameter/Member/VariableType` at `error` severity is exactly the gate that catches it, and these are `strict`-only rules; (2) native JSON + verified exit contract + single `uvx` binary (Node bundled in the wheel — verified by running it); (3) editor==CI parity; (4) pyproject config-as-data. mypy 2.5 stays available as an *optional* differential checker (it catches a disjoint bug set) but does not earn a mandatory slot in a latency-bounded agent loop. **ty 1.4.0** is CI-ready mechanically in 2026-12 (1.x versioning, documented exit codes 0/1/2/101/130, suppression/config/rules docs, third-party support pages for pydantic/attrs/pytest/django) and is 10–100× faster — verdict: **secondary/watchlist**; do not make a 1.4.0 checker the sole primary until its rule surface stabilizes (assessment, labeled inferred).

**Neither mypy nor pyright gives architecture-test guarantees** (module boundaries, import direction) — that is not their job. Dedicated gates:

| Candidate | License | Config | Determinism | Fail-closed | Contracts |
|---|---|---|---|---|---|
| **import-linter 2.17** | BSD-2-Clause | `.importlinter` INI or `[tool.importlinter]` | static import graph, no caching surprises | **exit 1 on violation, 0 clean (empirical)** | forbidden, protected, **layers**, independence, private-modules, acyclic-siblings, custom (docs verified) |
| tach 0.35.3 | MIT | `tach.toml` | static import graph; `tach map --output` JSON graph | nonzero on violations (**exact codes undocumented — unverified**); still 0.x | modules + explicit dependencies, **public interfaces** (deep-coupling prevention), layers, `check-external` (declared vs actual third-party deps), `tach test` impact analysis |

**Verdict:** **import-linter as the mandatory architecture gate** (2.x stable line, verified exit contract, layered contracts = direct parity with .NET layering tests). **tach is the better *graph* tool** (`tach map` JSON feeds the agent loop; `check-external` catches undeclared third-party imports — a real hole import-linter doesn't cover); run it as a secondary advisory gate, and re-evaluate its 1.0. For `camoufox`-class untyped deps, add an import-linter `forbidden` contract forcing all camoufox imports through one typed facade module.

---

## Section 4 — Security linting: bandit vs semgrep OSS

| Axis | bandit 1.9.4 | semgrep CE 1.189.0 (OSS engine) |
|---|---|---|
| Analysis | AST-pattern + simple dataflow-ish heuristics; **no taint** | **taint mode exists but CE taint is single-file, single-function** (semgrep's own docs/comparison — verified). Inter-file/inter-procedural taint = Semgrep Pro (paid) |
| Ruleset | in-package, versioned with the wheel → **fully offline, deterministic, license Apache-2.0** | Registry rules: **Semgrep Rules License v1.0** (internal-business-use only, since 2024-12 — not OSS); third-party registry rules keep source licenses; your own local rule dirs = your license, offline |
| Network behavior | none | pulls rules from semgrep.dev unless `--config=<local dir/file>`; **`--metrics=off` mandatory in gates**; metrics auto-send only when rules come from the Registry or logged in (docs) |
| Determinism knobs | `-c pyproject.toml [tool.bandit]`, tests/skips lists, `# nosec B602,B607` scoped suppression, `--ignore-nosec` to *audit* suppressions | pin engine version + local rule dir + `--metrics=off` + `SEMGREP_ENABLE_VERSION_CHECK=0` (flag exists) → deterministic |
| Output | json/yaml/xml/csv/txt/html; **SARIF only with `[sarif]` extra**; SARIF embeds `endTimeUtc=now()` → **nondeterministic artifact bytes** (source-verified from formatter code) | `--json`/`--sarif` + `--*-output=` files; schemas versioned in semgrep-interfaces repo |
| Exit codes | 1 findings / 2 error (empirical); **`--exit-zero` exists — banned in gates** | **0 unless `--error`** → must run `semgrep scan --error`; 2/3/4/5/7/8/13 documented |
| FP behavior in async/subprocess-heavy code | predictable, few rules → low FP; the painful one is S603/S602 on every subprocess call (this codebase spawns browsers) → handle via scoped `# nosec` with IDs and an `--ignore-nosec` audit pass; **FP assessment is desk judgment, not a measured benchmark** | community python rules (710+ for python under Pro; 3000+ community overall — marketing numbers) vary in quality; taint FPs concentrate in async glue; **not measured here** |

**Taint-mode sketch (local rule dir, JSONL untrusted → dangerous sinks).** Honest scope note: under CE this proves intra-function flow only — which is still worth a gate slot because the real JSONL→sink bugs are usually one function deep (`handle_line()`):

```yaml
# rules/jsonl-boundary.yaml  (pinned local dir; run with --metrics=off)
rules:
  - id: jsonl-untrusted-to-subprocess
    languages: [python]
    mode: taint
    message: Untrusted JSONL field reaches a subprocess/shell sink
    severity: ERROR
    metadata:
      cwe: "CWE-78: OS Command Injection"
    pattern-sources:
      # anything read from a parsed untrusted bundle record
      - pattern: json.loads(...)
      - patterns:
          - pattern: $rec[$KEY]
          - metavariable-pattern:
              metavariable: $rec
              pattern: $rec          # record fields of parsed lines
      - pattern: record.get(...)
    pattern-sinks:
      - pattern: subprocess.$METHOD(..., shell=True)
      - pattern: subprocess.$METHOD($CMD, ...)
      - pattern: os.system(...)
      - pattern: os.popen(...)
      - pattern: eval(...)
      - pattern: exec(...)
      - pattern: sqlite3.$CONN.execute($Q + ...)
    pattern-sanitizers:
      - pattern: allowlisted_command($X)   # your internal allowlist validator
    pattern-validators:
      - pattern: $X == $CONSTANT
```

**Verdict:** bandit earns the mandatory gate slot (offline, deterministic, Apache-2.0, JSON out, verified exits). Semgrep CE earns an **optional deep-scan tier** with a *pinned local rule directory* (never `--config auto` in gates: registry rules are SRL-licensed, network-fetched, and metrics-bearing); it cannot deliver the interprocedural JSONL guarantee the desk actually wants without the paid engine. If only one slot: **bandit**.

---

## Section 5 — Dependency hygiene

### uv (0.13.16) — verified flag semantics via `--help`

- `uv lock --check` — assert `uv.lock` up to date, no write (gate). `--check-exists` — assert lock exists. `--locked` — assert lock unchanged. `--frozen` — don't update lock.
- `uv sync --frozen` — install exactly from lock (image build). `uv sync --check` — verify env is synchronized.
- `--exclude-newer <date>` / per-package `--exclude-newer-package`, env `UV_EXCLUDE_NEWER` — freeze resolution universe; set `tool.uv.exclude-newer` in pyproject for reproducible re-locks.
- `uv export --format requirements-txt` — **hashes included by default**; `--no-hashes` omits (verified). Pair with `--frozen`.
- `uvx --from <pkg>==<ver> <exe>` / `uv tool install <pkg>==<ver>` — pinned tool runners.

### pip-audit vs osv-scanner

| Axis | pip-audit 2.10.1 | osv-scanner v2.7.1 |
|---|---|---|
| uv.lock input | **No.** `--locked` audits lockfiles found for a project path but "only `pyproject.toml` and `pylock.*.toml` are supported" (README, verified) → audit `uv export`ed requirements instead | **Yes — `uv.lock` is a supported lockfile** (supported-artifacts table, verified) |
| Formats | columns/json/cyclonedx-json/cyclonedx-xml/markdown | json/sarif v2.1.0/cyclonedx/spdx/html/markdown/vertical |
| Suppression | `--ignore-vuln ID` (aliases CVE/GHSA supported), repeatable, versioned in a wrapper script | `osv-scanner.toml` `[[IgnoredVulns]]` with `reason` + `effectiveUntil` expiry, and `[[PackageOverrides]]` — **config-as-data with expiry beats script flags** |
| Offline | no (PyPI JSON API / OSV API; pip HTTP cache only) | **yes**: `--offline-vulnerabilities` + `--download-offline-databases`; DB via `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` or manual `gs://osv-vulnerabilities/<ECO>/all.zip`; commit-level scanning unsupported offline |
| Exit | 0/1 only, cannot be suppressed | 0/1/**128 when nothing found** → an empty/missed lockfile must be treated as a gate failure, not a pass |
| Extras | `--require-hashes` (hash-checking mode), `--no-deps`, `--disable-pip` | `--call-analysis=<lang>` reachability |

### SBOM — cyclonedx-py 9.0.2

Subcommands: `environment` (aliases env/venv), `requirements`, `pipenv`, `poetry`. **No uv lockfile parser** (docs: "uv manifest and lockfile are not explicitly supported", tickets #604/#1029) — the supported path is `cyclonedx-py environment "$(uv python find)"` against the uv-created venv (docs give exactly this example). Spec: `--sv` 1.0–1.7, **default 1.6**. Reproducibility: `--output-reproducible` drops time/random values and honors `SOURCE_DATE_EPOCH` as the SBOM timestamp (verified from `--help`). JSON output, `--validate` on by default.

### Where each runs

| Layer | Runs |
|---|---|
| **Box-image build (image CI)** | `uv lock --check` → `uv sync --frozen` → `pip-audit -r exported --require-hashes --no-deps` (network OK here) → `osv-scanner scan source -L uv.lock` → `cyclonedx-py environment "$(uv python find)" --output-reproducible` → SBOM attested into the image |
| **Host dev machine** | same tools via `uvx` pins; `uv lock` freely; randomized Hypothesis profile; pre-commit optional convenience |
| **Ephemeral runtime container** | **no installs, no audits** — wheels baked at build; gate reduced to a startup assertion: environment is `uv sync --frozen`-clean (fail-closed if site-packages ≠ lock) |

Hash-pinning: `uv export --format requirements-txt --frozen` (hashes on by default) is the artifact pip-audit audits with `--require-hashes`; the runtime image installs from `uv.lock` itself (which already carries hashes).

---

## Section 6 — Test gates

**Coverage floors (coverage.py 7.18.0):**

- `[tool.coverage.run] branch = true` — branch coverage on classifiers/normalizers where state machines live.
- Floor: `[tool.coverage.report] fail_under = 85` (pick per repo); `coverage report --fail-under=N` exits **2** below floor (verified empirically), `coverage json -o coverage.json` gives `totals.percent_covered` for the gate record.
- pytest-cov 7.1.0 wrapper (`--cov --cov-branch --cov-fail-under`) vs bare `coverage run -m pytest` + `coverage report`: **bare coverage** for gates — one fewer plugin in the loop, same artifacts (`coverage json`/`xml`); pytest-cov fine for dev ergonomics. `# pragma: no cover` audited by grep in the runner (count must not grow).
- Coverage floor caveat: line/branch coverage is a *floor*, not a behavior proof — see (b)3.

**Property-based testing (hypothesis 6.177.0) — where it pays off for THIS code:**

1. **JSONL writer roundtrip/idempotence:** `normalize(parse(line)) == normalize(line)`; `write(read(f)) == f` for canonical forms; `write(x); write(x)` byte-identical.
2. **Emission invariants (the trust-boundary contract):** for arbitrary parsed-record strategies — every emitted line: parses as JSON, is valid UTF-8, contains no raw control characters (`\x00-\x08`, `\n`, `\r` unescaped), round-trips field order, never emits a line where a `\n` inside a hostile field breaks framing.
3. **Classifier stability:** same-input-same-label (pure function property), permutation invariance of block lists where order is irrelevant, monotonicity/threshold properties, `label in LABEL_SET` always.
4. **Parser resistance:** `bytes` strategies (not just `text`) into the parser → either a typed error or a record, never a hang/UnicodeDecodeError escape; invalid-but-crafted inputs can't produce trusted-typed records.

**Determinism trade-off — verified Hypothesis mechanics:** settings.derandomize=True "seeds RNG from a hash of the test function, so every run tests the same set of cases until you update Hypothesis, Python, or the test function" (docs). **Hypothesis ships built-in profiles: `default` and `ci`, and the `ci` profile — `derandomize=True, deadline=None, database=None, print_blob=True` — auto-activates when the `CI` env var is set** (verified from the settings reference). Standard CI pattern for this desk:

```python
# tests/conftest.py
import os
from hypothesis import HealthCheck, settings

settings.register_profile("gate", derandomize=True, deadline=None, database=None,
                          max_examples=200, print_blob=True,
                          suppress_health_check=[HealthCheck.too_slow])
settings.register_profile("explore", max_examples=2000, deadline=None)  # random seed
settings.load_profile(os.getenv("HYPOTHESIS_PROFILE", "gate"))
```

Gate: `HYPOTHESIS_PROFILE=gate pytest` — deterministic, replayable, but **corpus-stale** (fixed seed never finds new bugs; the docs' own suggested arrangement is "quick deterministic tests on every commit, longer non-deterministic nightly run"). Local: random seeds (`explore`); any counterexample found gets pinned with `@example(...)` so the gate profile replays it forever. Also set `HYPOTHESIS_PROFILE` explicitly — the built-in `ci` profile hijacks the name and has `max_examples=100`.

---

## Section 7 — Wiring

**One gate = one artifact**, stable exit codes, JSON/SARIF per gate where the tool supports it:

| Artifact | Producer flag |
|---|---|
| `gates/format.diff` | `ruff format --check --diff` |
| `gates/lint.json` | `ruff check --output-format json` |
| `gates/lint.sarif` | `ruff check --output-format sarif` (native) |
| `gates/type.json` | basedpyright `--outputjson` |
| `gates/arch.txt` | lint-imports (text only — no JSON in tool) |
| `gates/sec.json` | bandit `-f json` (SARIF only behind extra; json is deterministic) |
| `gates/deps.sarif` | `osv-scanner scan source -L uv.lock --format sarif` |
| `gates/sbom.cdx.json` | cyclonedx-py `--output-reproducible` |
| `gates/coverage.json` | `coverage json` |
| `gates/tests.junit.xml` | pytest `--junit-xml` |

### Recommended pinning strategy (ONE)

**`uvx --from <pkg>==<version>` with versions read from a committed `tools/requirements-gates.txt` used identically on the dev machine and baked into the box image; pre-commit (optional, dev-only) pinned `rev:`s mirroring the same file; CI never invokes pre-commit and never trusts local hook state.**

- Single source of truth, no pipx env drift, uvx caches per exact version (repeatable bytes), works in the agent loop without venv activation.
- pre-commit bypass reality (verified docs): hooks run on **staged files only** by default, and both `git commit --no-verify` and the `SKIP=<id>` env var skip hooks → pre-commit is a *convenience*, never the gate. CI runs the runner below directly (`pre-commit` exits 1/3/130; `autoupdate --freeze` gives hash-pinned revs if you do use it locally).
- `tool.uv.exclude-newer` in pyproject makes re-locks reproducible even on the host.

### Fail-closed runner sketch (`gates.sh`)

```bash
#!/usr/bin/env bash
# Deterministic gate runner — fail closed.
# Tool versions are pinned in tools/requirements-gates.txt (single source of
# truth); the literals below must mirror it and are audited in step 0.
# `-e` is deliberately OFF: every gate's exit code is captured and aggregated
# at the end — one red gate must not mask the rest of the report.
set -uo pipefail
export LC_ALL=C.UTF-8 TZ=UTC PYTHONHASHSEED=0 SOURCE_DATE_EPOCH=1700000000
export PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1 NO_COLOR=1
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
ART="$PWD/gates"; mkdir -p "$ART"; rm -f "$ART"/*

# 0. Tool presence + version pin audit (fail closed on drift)
command -v uv >/dev/null || { echo "FATAL: uv missing" >&2; exit 70; }
v() { uvx --from "$1" "${@:2}" 2>/dev/null; }
v "ruff==0.17.7"         ruff --version         | grep -qx "ruff 0.17.7" || exit 71
v "basedpyright==1.40.2" basedpyright --version | grep -q "1.40.2"       || exit 71
v "import-linter==2.17"  lint-imports --version | grep -q "2.17"         || exit 71
v "bandit==1.9.4"        bandit --version       | grep -q "1.9.4"        || exit 71
v "coverage==7.18.0"     coverage --version     | grep -q "7.18.0"       || exit 71

# 1. Format  (0 clean / 1 dirty / 2 broken)
timeout 60  uvx --from "ruff==0.17.7" ruff format --check --diff >"$ART/format.diff"; G1=$?; echo "G1=$G1"
# 2. Lint   (0 / 1 / 2)
timeout 120 uvx --from "ruff==0.17.7" ruff check --output-format json >"$ART/lint.json"; G2=$?; echo "G2=$G2"
# 3. Types  (0 / 1)
timeout 300 uvx --from "basedpyright==1.40.2" basedpyright --outputjson >"$ART/type.json"; G3=$?; echo "G3=$G3"
# 4. Architecture (0 / 1)
timeout 60  uvx --from "import-linter==2.17" lint-imports >"$ART/arch.txt"; G4=$?; echo "G4=$G4"
# 5. Security (0 / 1 / 2)  — no --exit-zero, ever
timeout 120 uvx --from "bandit==1.9.4" bandit -c pyproject.toml -q -r src \
             -f json -o "$ART/sec.json"; G5=$?; echo "G5=$G5"
# 6. Lock freshness (nonzero = stale/missing)
timeout 60  uv lock --check; G6=$?; echo "G6=$G6"
# 7. Vulnerabilities (0 / 1 / 128=no-lock → FAIL)
timeout 300 osv-scanner scan source -L uv.lock --format sarif >"$ART/deps.sarif"; G7=$?; echo "G7=$G7"
# 8. Tests + property corpus + coverage floor (pytest 1 on failure; coverage exits 2 below floor)
HYPOTHESIS_PROFILE=gate timeout 900 uv run --frozen coverage run -m pytest -q --junitxml="$ART/tests.junit.xml"; G9=$?; echo "G9=$G9"
timeout 60  uv run --frozen coverage report --fail-under=85; G9b=$?; echo "G9b=$G9b"
timeout 60  uv run --frozen coverage json -o "$ART/coverage.json"; G9c=$?; echo "G9c=$G9c"
# Suppressions audit (advisory artifact for the reviewer leg; never a --exit-zero on the gate itself):
# ruff RUF100 already covers unused lint suppressions in G2; this audits bandit # nosec blocks:
uvx --from "bandit==1.9.4" bandit -c pyproject.toml -q -r src --ignore-nosec -f screen >"$ART/sec-nosec-audit.txt" || true

# Aggregate — fail closed: every gate must be EXPLICITLY 0.
# 124 = timeout kill (a hung gate is a failed gate); osv-scanner 128 (nothing found) is a FAIL.
GATE_IDS=(G1 G2 G3 G4 G5 G6 G7 G9 G9b G9c)
GATE_CODES=("$G1" "$G2" "$G3" "$G4" "$G5" "$G6" "$G7" "$G9" "$G9b" "$G9c")
FAIL=0
for i in "${!GATE_IDS[@]}"; do
  if [ "${GATE_CODES[$i]}" -ne 0 ]; then
    echo "RED: ${GATE_IDS[$i]} exit=${GATE_CODES[$i]}"; FAIL=$((10 + i))   # 10–19 = which gate failed
  fi
done
exit "$FAIL"   # 0 all green; 10–19 first red gate; 70 tooling absent; 71 pin drift
```

**Aggregate exit-code contract for the runner itself:** `0` all gates green; `10–19` per-gate finding codes (which gate failed is in the log + artifact); `70` tooling absent; `71` version-pin drift; `124` any `timeout` kill (a hung gate is a failed gate — deterministic, fail-closed). Gate tools' own codes (1 = findings, coverage 2 = floor missed, pip-audit 1 = vulns, osv-scanner 1 vulns / 128 nothing-found) are normalized by the runner before aggregation.

---

# Deliverable (a) — RECOMMENDED GATE SET

Assumption: ~15k LOC first-party, single `src/` package + `tests/`, 8-core Linux. Runtimes: measured where noted, otherwise estimated for the stated size.

| Gate | Tool@pin | Config ref | Exact gate command | Output | Runtime | Exit contract |
|---|---|---|---|---|---|---|
| G1 format | ruff@0.17.7 | `[tool.ruff.format]` | `ruff format --check --diff .` | diff artifact | ~0.5 s (est.; ruff is famously sub-second at this size) | 0/1/2 |
| G2 lint | ruff@0.17.7 | `[tool.ruff.lint]` below | `ruff check --output-format json --output-file gates/lint.json .` | json + sarif | ~0.5 s (est.) | 0/1/2 |
| G3 types | basedpyright@1.40.2 | `[tool.pyright]` below | `basedpyright --outputjson src tests` | json | ~10–30 s cold / 3–8 s warm (est.; smoke ran <2 s on probe) | 0/1 (empirical) |
| G4 arch | import-linter@2.17 | `.importlinter` below | `lint-imports` | text | ~1–3 s (est.) | 0/1 (empirical) |
| G5 sec-static | bandit@1.9.4 | `[tool.bandit]` below | `bandit -c pyproject.toml -q -r src -f json -o gates/sec.json` | json | ~1–3 s (est.) | 0/1/2 (empirical) |
| G5b taint (optional tier) | semgrep@1.189.0 | local `rules/` dir | `semgrep scan --config rules/ --metrics=off --error --json --json-output gates/taint.json src` | json/sarif | ~10–40 s (est.) | 0 unless `--error`; 1 findings; 2–13 errors |
| G6 lock | uv@0.13.16 | `uv.lock` + `tool.uv.exclude-newer` | `uv lock --check` | text | ~0.5–2 s (est.) | nonzero=stale |
| G7 deps-vuln | osv-scanner@v2.7.1 | `osv-scanner.toml` | `osv-scanner scan source -L uv.lock --format sarif --output-file gates/deps.sarif` | sarif v2.1.0 | 2–10 s online / 1–2 s offline (est.) | 0/1/**128=fail** |
| G8 sbom | cyclonedx-bom@9.0.2 | none needed | `cyclonedx-py environment "$(uv python find)" --sv 1.6 --output-reproducible -o gates/sbom.cdx.json` | CycloneDX JSON | ~1–3 s (est.) | 0/nonzero |
| G9 tests+floor | pytest@9.2.0 + coverage@7.18.0 | `[tool.coverage]` + conftest | `coverage run -m pytest --junitxml=... && coverage report --fail-under=85 && coverage json -o gates/coverage.json` | junit+xml+json | 3–8 min (assumption: suite size) | pytest 0/1/5; coverage 2 below floor (empirical) |
| G10 properties | hypothesis@6.177.0 (in G9) | conftest profiles | `HYPOTHESIS_PROFILE=gate` on G9 | junit | +~1–2 min (assumption) | pytest codes |

### Config sketches

```toml
# pyproject.toml (extract)
[tool.ruff]
line-length = 100
target-version = "py312"
extend-exclude = ["gates", "out"]

[tool.ruff.format]
quote-style = "double"
indent-style = "space"
docstring-code-format = false          # keep formatter surface minimal
# NOTE: never set `preview = true` in a gate repo.

[tool.ruff.lint]
select = [
  "E4", "E7", "E9", "W6",              # pycodestyle subset the formatter doesn't own
  "F",                                 # pyflakes
  "I",                                 # import order (formatter doesn't sort)
  "B",                                 # bugbear
  "S",                                 # flake8-bandit — the trust-boundary family
  "T20",                               # no print/pprint
  "TID251", "TID252",                  # banned-api (ban requests/os.system shims), no relative imports
  "PTH",                               # pathlib
  "DTZ",                               # tz-aware datetimes in bundles
  "ASYNC",                             # blocking calls in async executor code
  "TRY", "RSE",                        # exception hygiene (+ B904)
  "SIM", "PERF", "FURB",               # hygiene
  "C90",                               # mccabe (max-complexity below)
  "RUF",                               # incl. RUF100 unused-suppression, RUF012
  "SLF", "A", "INP", "ARG", "ERA",     # boundary + naming + hygiene
]
ignore = [
  "E501",        # formatter owns layout; best-effort wrap (docs)
  "S101",        # asserts — allowed in tests via per-file-ignores only
  "S603",        # subprocess-spawn-by-design in a browser executor; S602/S605/607 stay ON
  "ERA001",      # comment if you'd rather keep commented-code detection off during heavy refactors
]
[tool.ruff.lint.mccabe]
max-complexity = 10
[tool.ruff.lint.flake8-tidy-imports.banned-api]
"requests".msg = "use curl_cffi (TLS fingerprinting requirement)"
"os.system".msg = "banned; use subprocess with allowlisted argv"
[tool.ruff.lint.per-file-ignores]
"tests/**" = ["S101", "S105", "S106", "SLF001", "ARG001", "ARG002", "DTZ", "INP001"]
"src/bexec/facade_camoufox.py" = ["SLF001"]   # the one untyped-dep shim

[tool.basedpyright]                    # primary checker: basedpyright 1.40.2
include = ["src", "tests"]
typeCheckingMode = "strict"
pythonVersion = "3.12"
reportMissingTypeStubs = "none"        # typeshed gap tolerance, logged not fatal
reportUnknownMemberType = "error"      # the Any-bleed tripwires (strict already sets these;
reportUnknownArgumentType = "error"    #  listed explicitly so intent survives upgrades)
reportUnknownParameterType = "error"
reportUnnecessaryTypeIgnoreComment = true   # suppression discipline
reportImportCycles = "error"           # cheap architecture backstop
executionEnvironments = [
  { root = "tests", reportPrivateUsage = false, reportUnknownParameterType = false },
]
# camoufox is untyped (no py.typed — verified): every import must go through
# src/bexec/facade_camoufox.py, enforced by import-linter below.

[tool.coverage.run]
branch = true
source = ["src"]
[tool.coverage.report]
fail_under = 85
show_missing = true
exclude_also = ["if TYPE_CHECKING:", "raise NotImplementedError", "@abstractmethod"]
[tool.coverage.json]
pretty_print = false

[tool.bandit]
exclude_dirs = ["tests", "gates", "out"]
tests = ["B101","B102","B103","B105","B106","B107","B110","B112","B301","B324",
         "B404","B506","B507","B601","B602","B603","B605","B606","B607","B608","B612"]
# B603/S603-style spawn checks kept in ruff S-family; bandit handles the shell/surface set.
[tool.bandit.any_other_function_with_shell_equals_true]
shell = ["os.system", "os.popen"]
subprocess = ["subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"]

[tool.uv]
exclude-newer = "2026-12-16T00:00:00Z"   # reproducible re-locks

[tool.pytest.ini_options]
addopts = "-p no:cacheprovider --strict-markers --strict-config"
junit_family = "xunit2"
```

```ini
# .importlinter
[importlinter]
root_packages =
    bexec

[importlinter:contract:layers]
name = Layered architecture
type = layers
layers =
    bexec.api
    bexec.classifiers
    bexec.jsonl
    bexec.executors
    bexec.core

[importlinter:contract:untyped-facade]
name = camoufox only via typed facade
type = forbidden
source_modules =
    bexec.!facade_camoufox
forbidden_modules =
    camoufox

[importlinter:contract:classifiers-independent]
name = classifiers are mutually independent
type = independence
modules =
    bexec.classifiers.block
    bexec.classifiers.dom
    bexec.classifiers.fingerprint
```

Optional semgrep tier: the YAML sketch in §4, committed under `rules/`, invoked pinned and offline.

```python
# tests/conftest.py — Hypothesis profiles (see §6 for the trade-off)
import os
from hypothesis import HealthCheck, settings
settings.register_profile("gate", derandomize=True, deadline=None, database=None,
                          max_examples=200, print_blob=True,
                          suppress_health_check=[HealthCheck.too_slow])
settings.register_profile("explore", max_examples=2000, deadline=None)
settings.load_profile(os.getenv("HYPOTHESIS_PROFILE", "gate"))
```

Runner: `gates.sh` in §7.

---

# Deliverable (b) — THE 3 WEAKEST POINTS

1. **No taint/dataflow gate across the JSONL boundary.** Bandit is pattern-level; semgrep CE taint is single-file/single-function (verified from semgrep's own material). A hostile field that flows `parse_line() → record → helper() → subprocess` crosses functions and the gate sees nothing. The .NET desk's Roslyn dataflow analyzers (and even CA security rules) catch cross-method flow; this stack cannot. Mitigation inside the set: keep the JSONL→sink path **one function deep** as a written invariant enforced by the taint rule, put `allowlisted_command()` validators as the only sanctioned sanitizer, and property-test the boundary invariants (§6.2). Residual risk is real — record it, don't hide it.

2. **Any-bleed from the untyped edge dissolves the type gate exactly where it matters most.** camoufox ships no `py.typed` (verified); `json.loads` returns `Any`; patchright/curl_cffi are typed but shallow. basedpyright `strict` turns these into `reportUnknown*` errors, which forces either genuine typed facades or a growing pile of `# pyright: ignore[reportUnknown...]` — and every suppression is a silent hole (mitigated, not eliminated, by `reportUnnecessaryTypeIgnoreComment` + RUF100 + a CI-grep count on suppression comments). Unlike C#'s nullable-flow analysis, Python's checker cannot tell you "value *provably* checked before use" at the boundary — it can only prove the annotations agree.

3. **The test gate measures execution, not adversarial coverage — and its determinism knob is also its blindness.** An 85% floor is satisfied by tests that never feed hostile inputs to the parser; `derandomize=True` in the gate profile means the property corpus is a fixed seed that will never, on its own, find another bug (docs state the corpus only changes when the test/Hypothesis/Python changes). The randomized "explore" profile that actually finds new bugs is by definition nondeterministic and lives outside the deterministic loop. There is no mutation-testing gate in this set (mutmut-class tools are too slow/chaotic for a mandatory slot) — so "every emitted line parses" style invariants are only as strong as the properties you thought to write. Concrete desk rule: every trust-boundary bug found anywhere gets pinned as `@example(...)` + a new property, and the suppression/suppression-audit artifacts from G2/G5 are read by the reviewer leg, not just archived.

---

# Deliverable (c) — PARITY GAPS vs a roslyn-analyzer-class .NET setup

1. **Dataflow / nullable-flow analysis.** Roslyn gives the compiler-grade flow lattice: definite assignment, null-state ("maybe-null under dereference"), non-nullable field uninitialized warnings, interprocedural within-assembly flow, span/readonly discipline. Python: pyright/ty do intra-expression narrowing and `reportPossiblyUnbound`, but there is **no null-state model, no definite-assignment analysis, no cross-function nullability contract** in any shipped checker (analytical claim — no checker docs fetched claim it). For a desk whose core risk is "untrusted value reaches a sink unvalidated," this is the single biggest capability gap.

2. **Analyzer SDK and the severity continuum.** Roslyn analyzers are first-class compiler extensions: CA-rule packs + arbitrary custom analyzers with per-rule severity (`none→info→warning→error`), `.editorconfig`-managed, upgrade-safe; this desk's custom deterministic SARIF lint tool is exactly that pattern. Python has **no stable custom-analyzer SDK**: mypy plugin API is explicitly unstable, ruff's plugin surface is internal (its own crates are `0.0.x`, no stability guarantees — verified from the versioning page), and semgrep custom rules are pattern-level (no symbol model). The practical substitute is ruff's `banned-api` (TID251) + local semgrep rules + a grep gate — an order of magnitude weaker than a syntactic-semantic analyzer you write yourself.

3. **Architecture-test depth.** NetArchTest/ArchUnitNET operate on Roslyn's symbol/metamodel: you can assert "types in X must not use members of Y," catch attribute/generic/member-level violations, and run over any compiled assembly. import-linter/tach see **only the import graph** — no member-level rules, no call graph, no runtime/assembly introspection. tach's public *interfaces* are the closest feature and still purely import-shaped. Also: .NET layering tests run against binaries (post-build, all languages in the assembly); Python gates run over source only.

4. **SARIF-native ecosystem — parity is partial but better than its reputation.** Ruff now emits SARIF natively (verified 0.17.7) and osv-scanner does too; but mypy/basedpyright emit JSON (not SARIF), import-linter emits text only, bandit's SARIF is extra-gated and **embeds a wall-clock timestamp** (nondeterministic artifact), semgrep needs `--error` to even have a fail-on-findings exit. In .NET, SARIF v2.1 with rule metadata, fix-artifacts and conversion to GitHub code scanning is the default for every analyzer. Python gate output is heterogeneous JSON-shaped; plan a normalization step (jq per gate) into the loop.

5. **Dynamic-language escape hatches.** C# code that escapes static analysis (`dynamic`, reflection, LINQ-expression tricks) is rare and flagged idiomatic; Python code does it *at the boundaries by default*: `getattr`/`setattr`, `**kwargs` pass-through, `importlib` dynamic imports (not gated by any recommended rule family), monkeypatching in tests, metaclass magic, and `Any` flowing from `json.loads`. Every static gate here has these blind spots, and no gate can fully close them; the honest compensations are the property-based boundary invariants (§6), the facade/import-linter containment for untyped deps, and reviewer-leg attention to suppression counts.

6. **Where Python is genuinely at parity (worth stating honestly):** formatter determinism discipline (versioned style epochs + `--check` exits) ≈ `dotnet format` discipline; uv lock+`--check`+`exclude-newer` ≈ NuGet lock-file reproducibility; ruff editor==CI parity ≈ Roslyn editor==compiler parity; coverage floors and pinned-tool runners are as deterministic as their .NET counterparts. The gaps are concentrated in analysis depth (1, 2, 5) and artifact uniformity (4), not in wiring discipline (7).

---

## Unverified / inferred items (explicit)

- osv-scanner Apache-2.0 license: from project reputation, LICENSE file not fetched. **unverified**
- tach exact exit-code numbers: not documented in fetched docs; "nonzero on violation" inferred from CI guidance. **unverified**
- pytest exit codes 2/3/4 (interrupt/internal/usage): documented convention, not re-verified this session (0/1/5 verified empirically). **partially verified**
- ruff native SARIF: verified present in 0.17.7; first-introducing version not determined. **partially verified**
- bandit SARIF availability timeline (moved behind `[sarif]` extra at some version between 1.8.x and 1.9.x): behavior verified on 1.9.4 (absent without extra), history not reconstructed. **partially verified**
- cyclonedx uv-lock support tickets #604/#1029 status/date: quoted from official docs, not independently checked on the tracker. **nearest**
- Semgrep FP-rate and scan-duration claims for async/subprocess-heavy code: desk assessment, no benchmark run. **inferred**
- ruff formatter idempotence: design-implied, no formal published guarantee sentence found. **inferred**
- pip-audit "esms" service semantics (new in 2.10 help): listed, not investigated. **unverified**
