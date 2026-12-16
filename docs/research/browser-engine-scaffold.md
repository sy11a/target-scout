# Scaffold: adaptive browser engine + autonomy (research agent, 2026-12-16)

Source: research subagent blocked by lean-worker-guard (no live fetches). Model recall
with confidence tags [H] rely / [M] verify / [L] lead. Parent-session GitHub API pass
confirmed activity/licenses for the core picks (marked ✓; see market-landscape.md §2).

## Executive recommendation (agent's)

1. **Engine core: Playwright (Python) used directly, wrapped in our own
   "snapshot → ref → deterministic action" executor** — copying the Playwright MCP
   protocol (a11y-tree snapshot with stable refs), not adopting an agent loop. Executor
   must be token-free, replayable, structured signals — the goldfish contract (uicheck
   already is this shape in .NET). [H/M]
2. **Stealth: patchright as default Chromium lane** (fixes the CDP `Runtime.enable`
   leak; docs: persistent context + `no_viewport`, avoid headless-shell, Xvfb);
   **curl_cffi HTTP-first** before spending a browser; **camoucat (ex-Camoufox) only for
   high-friction/tor lanes** (Firefox; SOCKS auth + per-context proxy native);
   **browserforge** for coherent identities. Drop playwright-stealth (detectable
   evasions) and undetected-chromedriver (legacy; author moved to nodriver). [M]
   Parent-session check: patchright ✓ 5.4k Apache pushed today; camoucat ✓ 14.7k MPL-2.0
   pushed 2026-12-15 (rename story unverified but active); browserforge ✓ pushed today;
   nodriver ✓ 5.2k AGPL.
3. **Autonomy: goldfish-leaning hybrid** — deterministic block classifier + static policy
   table handles common cases at zero tokens; LLM invoked only at plan-compile and on
   unclassified states. Cost scales with novel sites/blocks, not steps × page-size. [H
   for the pattern]
4. **Egress: enforce with the network namespace, not browser flags.** One browser per
   proxy lane (Chromium proxy is launch-time). Local no-auth SOCKS forwarder (gost/
   microsocks/3proxy) chaining to the authenticated upstream (Chromium lacks SOCKS
   auth); unique SOCKS username per container for tor circuit isolation. Startup leak
   canary (IP echo + WebRTC ICE + DNS probe), fail closed. [H/M]

## Agentic frameworks landscape

| Product | License | Model in loop | Local browser+SOCKS | Local models | Verdict |
|---|---|---|---|---|---|
| browser-use ✓123.7k MIT [M] | MIT | every step (element list → model picks index) | yes, Playwright-level | yes (LangChain/Ollama) | reference, not core: steal signal schema (`AgentHistoryList`, `ActionResult`); loop is the anti-pattern for us |
| Stagehand ✓26.3k MIT | MIT | per call: `observe()` (model) → `act()` (deterministic) / `extract()` | yes; CDP attach | yes (OpenAI-compatible/Ollama) | closest public analog to goldfish; TS; observations are plain data → compilable plans |
| Skyvern | AGPL-3.0 | per step (DOM+vision) | self-host docker | via LiteLLM | copyleft; YAML workflows mixing code/LLM blocks = useful reference |
| crawl4ai ✓89.1k Apache | Apache-2.0 | none by default (CSS strategies; optional LLM strategy) | `BrowserConfig(proxy=socks5://…)` | `LLMConfig(provider="ollama/…")` | good for the mapping/crawl phase; error reporting thin (`success`, `error_message`) |
| Notte | Apache-2.0 [M] | optional; `session.scrape()` → enumerated action space | per-session proxy | [L] | cleanest "structured signal" producer; verify health |
| Steel.dev | MIT [M] | none (browser infra: session pool, per-session proxy, viewer) | yes (its purpose) | n/a | architecture reference for a browser-pool; we need disposable singletons |
| AgentQL | proprietary API | n/a | cloud only | no | excluded: third party sees all targets |
| Playwright MCP | Apache-2.0 | model lives in MCP client; tool side deterministic | `--proxy-server`; `--cdp-endpoint` | any MCP client | **best protocol to copy** (a11y snapshot + refs, console/network events, per-action success) |

**Error-taxonomy reality [M]:** Crawlee most structured (session error score,
`markBad()`, `ErrorSnapshot`, statistics); crawl4ai = string; browser-use/Stagehand/
Skyvern/LaVague = raw error string fed to their model; Scrapling = `NotFoundError` vs
HTTP status; FlareSolverr = hard-coded Cloudflare heuristics. Nobody ships a unified
typed vocabulary with confidence + evidence → our build (see signal vocabulary in
market-landscape.md §3 C1).

**Local models [M]:** mechanically yes everywhere (Ollama/LiteLLM/OpenAI-compatible);
per-step grounding with small local models is unreliable, but goldfish narrows the
model's job (compile plan from compact snapshot; classify pre-digested block signal) —
within reach of a mid-size local model. Strongest argument for the goldfish point:
**narrow the model's job, not the model.**

## Self-healing parsing

Scrapling ✓BSD-3 (109.6k): `Adaptive` elements store multiple locating signatures
(CSS path, attrs, text, tag, nth-child, XPath); re-find by exact signature then
similarity scoring; returns new element + locator; `NotFoundError` when no match.
Healing within a run; persisted-healing across containers = our build (signature store
on mounted volume). Crawlee ✓: not locator healing but resilience plumbing
(`BrowserPool`, `SessionPool` with cookies + error score + `markBad()`,
`ProxyConfiguration` tiers, `RequestQueue`, `ErrorSnapshot` HTML+screenshot on failure).
Healenium (Apache-2, Java+Postgres): healing algorithm reference — too heavy for
disposable containers; port the algorithm. Playwright built-ins: role/text locators
survive refactors; web-first auto-retrying assertions; actionability checks — base layer.

## Published evidence (ALL UNVERIFIED — fetch before citing)

ReWOO (arXiv 2305.18323): planner/worker split vs ReAct — several-fold lower tokens at
equal/better accuracy. Plan-and-Act (arXiv 2503.09572): planner+executor improves
long-horizon web tasks. "The Complexity Trap" (arXiv 2508.21433): observation masking →
consistency + fewer tokens. Web-agent failure analyses (2025): most failures are
infeasible actions / planning errors, early detection feasible. Anthropic "Building
effective agents" (2024): prefer workflows over autonomous agents when decomposable [H].
No source publishes cost/latency comparison of plan-execute-verify vs per-step on block
handling → we need our own A/B.

## Container/egress pitfalls (the twelve)

1. Chromium proxy = launch-time → one lane = one browser = one container.
2. No SOCKS user/pass in Chromium → local forwarder; tor: unique SOCKS username per
   container (circuit isolation).
3. Implicit bypass for loopback/single-label hosts; `<-loopback>`; sealed netns fails
   closed — log attempts.
4. DNS: `socks5://` = remote DNS for pages, but Docker resolver 127.0.0.11 answers
   local prefetch/mDNS → netns seal, allowlist proxy port only, reject UDP/53.
5. WebRTC STUN ignores SOCKS → `--force-webrtc-ip-handling-policy=
   disable_non_proxied_udp` + UDP seal.
6. `--disable-quic`; end-to-end TLS through SOCKS keeps JA3/JA4/H2 frames authentic;
   never TLS-terminating proxies.
7. Background-noise flags; bake browsers into images (`PLAYWRIGHT_BROWSERS_PATH`).
8. Fingerprint coherence: fonts (Cyrillic!), TZ, LANG, locale/timezone, browserforge
   identity, exit geo must agree. RU traffic Chrome-dominant → Chromium default lane;
   Firefox-family for tor/high-friction.
9. `--no-sandbox` or seccomp profile; `/dev/shm` ≥1GB or `--disable-dev-shm-usage`.
10. Headless-shell detectable (default since Playwright 1.49) → `channel="chromium"`
    new-headless or Xvfb.
11. Tor lane: `.onion` needs remote DNS (Chromium socks5 does); Chrome over tor is
    anomalous → camoucat or HTTP-only curl_cffi for `.onion`.
12. Leak canary at start, fail closed: IP echo + RTC candidates + canary DNS all match
    the proxy exit.

Detection harness for lane health / image regression tests: brotector (Vinyzu),
CreepJS, Sannysoft, browserleaks, tls.peet.ws.

**Per-container recipe [M]:** `python:3.12-slim` + patchright + full Chromium (Xvfb) +
curl_cffi + browserforge + gost forwarder; sealed netns; profile record mounted
read-only (fingerprint + proxy upstream + geo); snapshot/ref protocol; verdict line to
stdout; SQLite locator/signature store on mounted volume (cross-container healing).
Alternate camoucat image as second lane.

## Gaps nobody covers (agent's list)

1. Unified block classifier + typed vocabulary incl. RU-side challenges.
2. Sealed-egress guarantee + leak canary (browser flags are not a boundary).
3. Plan compiler: LLM → narrow IR → deterministic executor with replay artifacts
   (Stagehand observations + Playwright MCP refs are raw material; no framework
   produces versioned replayable plans with budget caps and one-line verdicts —
   uicheck's shape; port the protocol).
4. Cross-container locator healing.
5. Profile coherence service (fingerprint ↔ exit geo ↔ headers ↔ TLS across HTTP-first
   and browser phases).
6. Per-task cost/telemetry ledger (tokens, latency, bytes, escalations) to tune the
   reflex/escalation threshold.
7. Stealth A/B harness on detection pages per lane per image build.
8. Captcha policy: detect + classify; solving is untrusted third-party → default
   **report, don't solve**.
