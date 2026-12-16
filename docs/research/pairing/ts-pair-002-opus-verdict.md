# Gate plan for the Osmedeus v5 fork: review of the GLM analysis and final answer (2026-12-16)

## Part 1: Where the GLM analysis is wrong or weak

**The "all verified today" table is not reliable.**
- **govulncheck version is wrong.** GLM lists v1.1.4 (January 2025) and says "releases infrequent." The Go source mirror shows tags v1.7.0, v1.8.0 and **v1.9.0**, with v1.9.0 on a recent master commit ([vuln log](https://go.googlesource.com/vuln/+log)). I could not confirm the exact date. So at least one "verified" row is stale, and the other version pins need re-checking before they go into the ledger.
- **staticcheck checks out.** 2026.2.2 matches the v0.8.2 module published 2026-10-12 ([pkg.go.dev](https://pkg.go.dev/honnef.co/go/tools)).
- **The Fedora claim is wrong.** GLM says none of the Go lint tools are in Fedora. Fedora does package staticcheck as `golang-honnef-tools`. It has had build and install failures, though ([RH bug 2434567](https://bugzilla.redhat.com/show_bug.cgi?id=2434567)), so the advice to use pinned user-space installs still stands.
- **golangci-lint install advice is confirmed.** The docs recommend the binary over `go install` and tool directives ([install docs](https://golangci-lint.run/docs/welcome/install/local/)).

**Unverified Osmedeus claims.**
- I could not confirm the `workflow lint` rule names, the flags (`--check`, `--format github`), or that `undefined-variable` is off by default. Run `osmedeus workflow lint --help` before relying on any of it.
- What I could confirm: the linter lives in `internal/linter`, and rules plug in through a `LinterRule` interface registered in `GetDefaultRules()` ([docs index](https://docsearch.algolia.com/mcp/docs/repo/j3ssie/osmedeus)).
- Adding a JS function means editing `goja_runtime.go` and `constants.go`. That supports GLM's point that the "registries" require edits to upstream files.

**Attack angles:**

1. **Gates on upstream code are noise.** GLM already concedes this by not linting upstream, which is right. What it missed is the most useful upstream gate: **run upstream's own `go test ./...` at every upstream merge.** That checks whether your registration edits broke their behaviour, which build and vet cannot catch. For upstream code, build + vet + their tests is the honest ceiling.
2. **govulncheck.** It is mostly theatre on a dependency tree you don't change, except that this engine processes hostile scan output, so a reachable vulnerability matters. Run it when you merge upstream, not weekly.
   - GLM missed a real trap: with `-json`, govulncheck exits 0 even when it finds vulnerabilities ([commit](https://go.googlesource.com/vuln/+/133eae58e0e3ec4f7f3127f2c21fdf420128f151)). A wrapper must parse the output, not trust the exit code.
   - GLM's "empty database gives a silent green" claim is **unverified**. Test it once yourself.
3. **golangci-lint sprawl.** Running it on a few thousand lines of your own code adds a GPL binary, a v2 config that changes often, and style linters (revive, gofumpt) that create churn. staticcheck + vet + gofmt covers the classes that matter. **Drop golangci-lint.** SARIF output has no consumer here anyway.
4. **Two tiers of strictness.** This survives the attack. Your own code is the only code you can fix, so a stricter tier there is honest. The real risk is different: bugs sit at the boundary where your code calls upstream APIs, and the fuzz and integration tests must exercise that boundary.
   - GLM contradicts itself here. It proposes `FuzzRenderTemplate`, but template rendering is upstream code. Fuzz your own parsers and adapters only.
5. **Homegrown YAML checks.** A hand-written JSON Schema will drift from upstream's Go structs. Drop it, which also means not installing check-jsonschema.
   - GLM ignored the cheapest option: upstream has a pluggable lint-rule interface. **Contribute the template-injection rule upstream.** The fork then carries nothing, which is how actionlint-style checks end up maintained.
   - Keep a small out-of-tree checker only until that rule is merged.
6. **Solo-desk upkeep.** In practice the first to die will be the weekly govulncheck triage, then the schema, then scheduled fuzz sessions. The seam gate and seed-corpus tests survive because they cost nothing to keep green.

## Part 2: Final answer

**Verdict.** Keep the gate set small. Have one gate that enforces the house policy, strict checks on your own code only, and upstream code checked only by build, vet and upstream's own tests. Drop golangci-lint, semgrep and the hand-built schema for now. Push the YAML security check upstream.

**The 7 recommendations that survived the attack**

1. **Seam gate (blocking, about 1 second).**
   - Any upstream file changed since `UPSTREAM_PIN` must be on a ledgered allowlist.
   - Any new `.go` file must sit under your own directory.
   - Add a **line budget** for each allowed file; a file-level list alone doesn't bound how big the patch gets.
2. **Upstream tree: `go build ./...`, `go vet ./...`, and upstream's `go test ./...` at each upstream merge.** Nothing stricter on code you don't own.
3. **Your code: staticcheck 2026.2.2 with SA, S and U1000 enabled, ST and QF disabled, plus `gofmt -l`, run only on your own directory (blocking).** Install with Go `tool` directives in a separate `desk-gates` module.
4. **Fuzz seed corpora as ordinary `go test` cases, for your own parsers and adapters only (blocking, seconds).** Run longer fuzz sessions by hand when that code changes, not on a schedule.
5. **Workflow YAML.**
   - Run upstream `workflow validate` / `lint` on your own workflows. The exact flags are **unverified**, so check `--help` first.
   - Add one narrow out-of-tree check: template variables interpolated into shell (`$(`, backticks, `eval`, `| sh`) or into JS `condition:` fields.
   - Contribute that check upstream as a `LinterRule`.
6. **shellcheck at `--severity=warning`, on your own `.sh` files only.** A pinned binary is preferred; dnf is acceptable.
7. **govulncheck at upstream-merge time, advisory only.**
   - Pin the version (v1.9.0 tag observed; date **unverified**).
   - Use a local database snapshot and check it is non-empty before trusting a clean result.
   - Parse the JSON output instead of trusting the exit code.

**Skip:** golangci-lint, gosec, semgrep CE (intra-file only, and its rule licence restricts redistribution), SARIF output, and JSON Schema.

**Strongest counter-argument that still stands.** The house policy is partly a fiction. Upstream's extension points require editing upstream files (confirmed for JS functions; **unverified** for step types and runners). So the merge-conflict surface sits exactly in the files upstream is most likely to refactor. No linter reduces that cost. Only a smaller seam does, or getting upstream to accept a real plugin hook.

**Evidence that would flip the verdict**
- **Add golangci-lint back** if your own code grows past about 10k lines, or if staticcheck misses a defect class twice that errcheck or gosec would have caught.
- **Make govulncheck weekly and blocking** if a reachable advisory ever lands in a dependency that touches scan inputs.
- **Build your own schema** if upstream rejects the lint-rule PR, or if silently dropped YAML keys cause a real incident.
- **Renegotiate the zero-patch policy** if two upstream merges in a row conflict in the seam files.

Sources: [go vuln log](https://go.googlesource.com/vuln/+log), [govulncheck JSON exit-code commit](https://go.googlesource.com/vuln/+/133eae58e0e3ec4f7f3127f2c21fdf420128f151), [staticcheck on pkg.go.dev](https://pkg.go.dev/honnef.co/go/tools), [staticcheck 2026.2](https://newreleases.io/project/github/dominikh/go-tools/release/2026.2), [RH bug 2434567](https://bugzilla.redhat.com/show_bug.cgi?id=2434567), [golangci-lint install](https://golangci-lint.run/docs/welcome/install/local/), [Osmedeus docs index](https://docsearch.algolia.com/mcp/docs/repo/j3ssie/osmedeus), [actionlint checks](https://www.github.com/rhysd/actionlint/blob/main/docs/checks.md)
