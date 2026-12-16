I'll follow the research skill: launch a background research agent against primary sources. First, a quick look at the workspace and the desk's software-dev store conventions so the note lands in the right place.
The workdir is a scratch session dir (no repo convention), and the software-dev store writes go through its own authoring procedure — so the research note lands in the session workspace, with store promotion flagged as a follow-up for you. Launching the research agent now.
Research launched (background agent, primary-source verified). It will produce `python-quality-gates-2026.md` in this session's workspace, covering:

- **Section 0** — a verification table (version, release date, exact license, maintenance status, exit-code contract, JSON/SARIF support) for ~19 tools: ruff, mypy, pyright, basedpyright, ty, bandit, semgrep OSS, pip-audit, osv-scanner, cyclonedx-py, uv, pytest/pytest-cov/coverage.py, hypothesis, import-linter, tach, pre-commit — each fact fetched from the PyPI JSON API / GitHub releases today, labeled verified or explicitly unverified.
- **Sections 1–7** — your seven questions, tuned to the desk's threat model (hostile JSONL trust boundary, subprocess/eval surfaces, async browser-executor stack), including a semgrep taint-rule sketch for untrusted-input→sink flows, a Hypothesis CI derandomization profile, and the box-image-vs-host gate split.
- **Deliverables** — (a) a recommended gate-set table with exact pinned commands, config sketches and expected runtimes; (b) the 3 weakest points; (c) honest parity gaps vs the roslyn-class .NET setup.

One desk-specific check I baked into the brief: it verifies whether patchright / curl_cffi / camoufox / browserforge ship `py.typed` or stubs — that decides the type-gate strictness tier, and it's a fact usually missed in generic write-ups.

The note lands in the session workspace (no repo convention here). If it survives your review, promoting it into `~/Knowledge/software-dev/Reference/` via the store's authoring procedure is your call — I'll flag it when the results are in. I'll summarize the findings here when the agent reports back.
The agent finished — verifying the note's quality before I summarize it here.
The note is thorough. Before I present it, two things: spot-check the one claim that contradicts my prior knowledge (the `cyclonedx-bom` vs `cyclonedx-py` naming flip), and fix a wart I spotted in the runner sketch (a broken helper function and `set -e` semantics that contradict its own exit-code aggregation story).
Independent spot-check confirms the surprising claims: PyPI `cyclonedx-py` is indeed dead at 1.0.1 (2024-01), the live tool is **`cyclonedx-bom` 9.0.2** (Apache-2.0, 2026-12-01), and ruff 0.17.7 / mypy 2.5.0 / basedpyright 1.40.2 all match. Now fixing the two defects I found in the runner sketch: an invalid placeholder helper, and `set -e` semantics that would abort before the exit-code aggregation the sketch promises.
Research complete and spot-verified. Full note: **`/tmp/opencode/ts-pair-001/python-quality-gates-2026.md`** (~510 lines: verification table, per-question analysis, config sketches, runner). Every version/license was fetched live today from PyPI JSON/GitHub releases; exit-code contracts marked **empirical** were actually executed via `uvx`. I independently re-fetched the four most surprising claims and they hold, and I repaired the runner sketch (broken helper line; `set -e` semantics that contradicted its own aggregation story — now `set -uo pipefail` + explicit per-gate capture + fail-closed aggregate, codes 10–19 = which gate went red).

## (a) Recommended gate set — tool@pin (2026-12-16 state)

| Gate | Tool@pin | Command core | Output | Runtime* | Exit contract |
|---|---|---|---|---|---|
| G1 format | ruff@0.17.7 | `ruff format --check --diff` | diff | ~0.5 s | 0/1/2 |
| G2 lint | ruff@0.17.7 | `ruff check --output-format json` (+ native SARIF) | json/sarif | ~0.5 s | 0/1/2 |
| G3 types | basedpyright@1.40.2 | `basedpyright --outputjson` (strict) | json | 10–30 s cold | 0/1 (empirical) |
| G4 arch | import-linter@2.17 | `lint-imports` | text | 1–3 s | 1=violation (empirical) |
| G5 sec | bandit@1.9.4 | `bandit -f json` — no `--exit-zero`, ever | json | 1–3 s | 0/1/2 (empirical) |
| G5b opt. taint | semgrep CE@1.189.0 | `--config rules/ --metrics=off --error` (pinned local rules only) | json/sarif | 10–40 s | **0 unless `--error`** |
| G6 lock | uv@0.13.16 | `uv lock --check` (+ `tool.uv.exclude-newer`) | text | ~1 s | nonzero=stale |
| G7 deps | osv-scanner@v2.7.1 | `scan source -L uv.lock --format sarif` — **reads uv.lock directly** | sarif | 2–10 s | 0/1/**128=nothing-found ⇒ FAIL** |
| G8 SBOM | cyclonedx-**bom**@9.0.2 | `environment "$(uv python find)" --output-reproducible` | CycloneDX 1.6 json | 1–3 s | 0/nonzero |
| G9/G10 tests+floor | pytest@9.2.0, coverage@7.18.0, hypothesis@6.177.0 | `coverage run -m pytest` → `coverage report --fail-under=85`; `HYPOTHESIS_PROFILE=gate` (derandomize) | junit/json | 4–10 min | coverage exits **2** below floor (empirical) |

*15k LOC assumption. **Pin strategy (one):** `uvx --from pkg==ver` from a committed pins file, identical on dev box and box image; pre-commit is dev-only (SKIP/--no-verify bypass makes it untrustworthy as a gate). **Split:** lock+sync+audit+SBOM in image CI; fast gates (G1–G5) on host; the ephemeral container runs nothing — wheels baked, startup asserts env == `uv.lock`.

Key choices: ruff `select` centered on **S/B/T20/TID251/PTH/DTZ/ASYNC/TRY/C90/RUF**, `E501` dropped (formatter owns layout; long hostile-URL strings would false-trip), **preview off** in gates; **basedpyright strict over mypy 2.5** (reportUnknown\* = the Any-bleed tripwire for hostile input; editor==CI same engine; wheel bundles Node); import-linter layers contract **plus a forbidden contract forcing camoufox through one typed facade** — wheel audit verified patchright/curl_cffi/browserforge ship `py.typed`, camoufox doesn't; Hypothesis pays off on JSONL writer invariants (every emitted line parses/UTF-8/no raw control chars) and parser roundtrips — derandomized in the gate, randomized `explore` profile locally, counterexamples pinned with `@example(...)`.

## (b) The 3 weakest points

1. **No cross-function taint across the JSONL boundary.** semgrep CE taint is single-file/single-function; bandit is pattern-level. A hostile field flowing `parse → helper → subprocess` is invisible. Mitigation: keep JSONL→sink paths one function deep as a written invariant + the taint rule; residual risk stands.
2. **Any-bleed dissolves the type gate exactly at the boundary** (`json.loads` → `Any`, untyped camoufox). Strict mode forces facades or a suppression pile; `reportUnnecessaryTypeIgnoreComment`+RUF100 mitigate but can't eliminate. Python has no null-state/definite-assignment proof, ever.
3. **The test gate measures execution, not adversarial coverage — and derandomize is also its blindness.** 85% is satisfied without hostile inputs; the fixed seed never finds new bugs; the bug-finding profile is by definition outside the deterministic loop. No mutation-testing slot. Desk rule: every trust-boundary bug becomes a pinned `@example` + new property.

## (c) Parity gaps vs roslyn-class .NET

1. **Dataflow/nullable-flow analysis** — no Python checker has compiler-grade null-state, definite assignment, or cross-function flow. Biggest gap for "untrusted value reaches sink unvalidated".
2. **No stable analyzer SDK** — mypy plugin API unstable, ruff internals unstable, semgrep rules pattern-level without a symbol model. Your custom SARIF lint has no Python equivalent; `TID251 banned-api` + local semgrep is an order of magnitude weaker.
3. **Architecture-test depth** — import-linter/tach see the import graph only: no member-level rules, no call graph, source-only (ArchUnitNET-class tools run on compiled symbols).
4. **SARIF is partial** — ruff and osv-scanner emit natively, but basedpyright emits JSON, import-linter text-only, bandit's SARIF is extra-gated **and embeds a wall-clock timestamp** (nondeterministic bytes). Plan a normalization step.
5. **Dynamic escape hatches at the boundaries by default** — `getattr`/`**kwargs`/`importlib`/monkeypatching/`Any`. Honest note in the file: formatting/lock/wiring discipline **is** at parity; the gaps concentrate in analysis depth.

## Gotchas worth memorizing

- `osv-scanner` exit **128 = "no packages found"** — an empty/missed lockfile must fail the gate, not pass it.
- `semgrep scan` **exits 0 on findings** unless `--error`; registry rules are **Semgrep Rules License v1.0 (not OSS, internal-use only)** and network/metrics-fetching — pinned local rule dir + `--metrics=off` only.
- bandit `--exit-zero` exists — banned in gates; SARIF only behind `bandit[sarif]`.
- pip-audit **does not read `uv.lock`** — audit `uv export`ed requirements (hashes on by default).
- SBOM tool is PyPI **`cyclonedx-bom`** (the `cyclonedx-py` name is dead at 1.0.1); `--output-reproducible` honors `SOURCE_DATE_EPOCH`.
- coverage.py is now plain **Apache-2.0** (current LICENSE fetched; the old GPL-era wording is gone).

**Caveats (labeled in the file's final section):** tach exit codes undocumented, osv-scanner LICENSE file not fetched, ruff formatter idempotence is design-implied not formally guaranteed, semgrep FP rates are desk assessment not benchmarked, pytest codes 2/3/4 not re-verified this session.

The note sits in session scratch. If it survives your review, promoting it to `~/Knowledge/software-dev/Reference/` via the store's authoring procedure is your call — I'd propose it as-is minus the desk-specific codenames.
