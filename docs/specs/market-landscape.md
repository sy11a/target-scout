# Target-Scout Engine — market landscape (2026-12-16)

Research status: **partial**. Method: GitHub REST API (repo activity, licenses, releases —
verified 2026-12-16), raw README/docs fetches, plus three research-agent scaffolds whose
tool access was blocked by the lean-worker guard (archived verbatim-ish in `research/`;
their inputs are tagged UNVERIFIED/leads and need confirmation; the parent-session API
pass already confirmed the core picks). Websearch was unavailable in this session; deep
web reading (vendor docs, benchmarks, captcha pricing) is still to do — see §8.

## 1. Executive summary

No single OSS product matches our constraints (untrusted-by-default tooling, ephemeral
boxes with a single proxy egress, RU+EN scope, felixCore evidence sink). The field splits
into (a) orchestration frameworks that run tools ON THE HOST un-sandboxed (reconftw, BBOT
mostly, reNgine), (b) container-per-module scanners (Artemis/karton — the isolation
exception), and (c) agent-era newcomers (2025–2026) that are evidence-linked and
policy-gated but young (CVEngine, redamon). Recommendation: **compose our own thin core**
and embed best-of-breed per component, every embedded tool running inside the box runtime.
Closest to "just extend": Osmedeus v5 (declarative workflows, Docker/SSH runners, sandboxed
execution claim, agentic LLM steps with ACP subprocess agents incl. OpenCode) — MIT,
active, but its security claims need vetting. Isolation/runtime reference: karton
(queue + container per module) and microsandbox (local-first microVM, MCP server exists).

## 2. Verified landscape (GitHub API, 2026-12-16)

Whole-product analogs:

| Product | Stars | Pushed | License | Verdict |
|---|---|---|---|---|
| BBOT (blacklanternsecurity) | 11.6k | today | AGPL-3.0 | embed/base candidate; Spiderfoot-inspired module/event graph; heavy ecosystem; v3.1.0 2026-11-12 |
| reNgine | 9.0k | 2026-12-15 | GPL-3.0 | inspiration; Django+Celery full platform, scan history with added/removed delta views |
| Osmedeus | 6.7k | 2026-11-25 | MIT | **base candidate #1**; v5.1.4; YAML workflows, hooks, decision routing, host/Docker/SSH runners, Redis master/worker, sandboxed execution (claim to vet), agentic LLM steps + ACP subprocess agents |
| Artemis (CERT-Polska) | 1.3k | today | BSD-3 | **isolation reference**; v4.0.0; karton: task queue, each module in its own container; nation-scale use |
| karton | 490 | 2026-12-14 | BSD-3 | queue+container runtime pattern to copy |
| sn0int | 2.6k | 2026-09-20 | GPL-3.0 | **module-contract reference**; untrusted modules run in a Lua sandbox with capability API + registry |
| CVEngine | 864 | today | GPL-3.0 | newcomer deep-dive: AI-first external ASM, continuous discovery, evidence-linked findings (request/response proof), CVE-watch matched to inventory, secrets page, SARIF export, Docker Compose self-host |
| redamon | 3.8k | 2026-12-11 | MIT | newcomer: agentic pentest platform — attack-surface graph, agent behind human approval gates, **Rules-of-Engagement enforcement, append-only audit trail**, local models supported (NVISO-backed) |
| OpenOSINT | 2.1k | 2026-12-15 | MIT | pattern: 21 tools behind NL chat + MCP server |
| xingrin → lunafox | 681 | 2026-09-21 | MIT | CN ASM platform; author rewriting in Go — churn signal |
| Axiom | 4.4k | 2024-09 | MIT | dead (fleet-fan-out idea lives on in our lanes) |
| Spiderfoot | exists | unverified | — | aging; BBOT is its successor in practice |
| Intrigue Core | gone | — | — | original repo vanished (only a Codacy test mirror matches) — cautionary tale |

Component candidates (all pushed within ~2 months unless noted):

| Component | Tool | Stars | License |
|---|---|---|---|
| Browser agents | browser-use | 123.7k | MIT |
| | Stagehand (Browserbase) | 26.3k | MIT |
| | crawl4ai | 89.1k | Apache-2.0 |
| | Scrapling (D4Vinci) | **109.6k** | BSD-3 |
| | botasaurus | 5.9k | MIT |
| Stealth layer | patchright (Kaliiiiiiiiii-Vinyzu) | 5.4k | Apache-2.0 |
| | camoufox → renamed daijro/camoucat | 14.7k | MPL-2.0 |
| | nodriver | 5.2k | AGPL-3.0 |
| | browserforge (fingerprints) | 1.3k | Apache-2.0 |
| | ghost-cursor | 1.6k | MIT |
| TLS-level fetch | curl-impersonate (lexiforest) | 2.9k | MIT |
| | curl_cffi (lexiforest) | exists | — |
| | tls-client (bogdanfinn) | 2.0k | BSD-3 |
| Challenge relay | FlareSolverr | 16.5k | MIT |
| WAF/protection detect | wafw00f | 6.6k | BSD-3 |
| | cdncheck (projectdiscovery) | 1.0k | MIT |
| Captcha OSS | ddddocr | 15.0k | MIT (pushed 2026-03 — slowing?) |
| | hcaptcha-challenger (QIN2DIM) | 2.6k | GPL-3.0 |
| Structure crawling | katana | 18.0k | MIT |
| | httpx / subfinder / nuclei | 10.8k / 15.0k / 33.8k | MIT |
| | gau (wayback+CT URLs) | 5.2k | MIT |
| | Amass → owasp-amass/amass | 15.6k | custom (NOASSERTION) |
| Fingerprinting | WhatWeb | 7.1k | GPL-2.0 |
| | Wappalyzer OSS repo | gone/unmaintained | — (dataset went commercial; go forks exist) |
| Content/boilerplate | trafilatura | 7.3k | Apache-2.0 |
| Delta/change | changedetection.io | 36.5k | Apache-2.0 |
| Evidence capture | SingleFile | 23.2k | AGPL-3.0 |
| | browsertrix (webrecorder) | 510 | AGPL-3.0 |
| Secrets | trufflehog | 30.1k | AGPL-3.0 |
| Workflow plumbing | Temporal | 25.1k | MIT |
| | Windmill | 19.1k | custom (AGPL-ish, NOASSERTION) |
| | Hatchet | 8.5k | MIT |
| Passive intel | mihari (IOC watch) | exists | — |
| | certstream (CT feed) | exists | — |
| Sandbox/runtime | microsandbox (superradcompany) | 9.5k | — local-first microVM + MCP server |
| | gVisor (gvisor/gvisor) | 20.3k | Apache-2.0 |
| | Firecracker | 38.6k | Apache-2.0 |
| | E2B | 15.3k | Apache-2.0 |
| Egress auditor | mitmproxy | 47.7k | MIT |
| Watch/alert (IOC) | mihari | exists | — |

Notes: MediaCrawler (72k stars) — **archived** 2026-12: the scraping space churns; pin
versions and prefer tools with org backing. browserless exists (self-host browser-as-a-service).

## 3. Component-by-component synthesis

### C1 Browser engine + autonomy
(merged with the browser-research agent's scaffold; its key claims cross-checked against
our GitHub API pass — agreement marked ✓, its confidence tags kept where still unverified)

**Recommended composition (three tiers + goldfish):**
- (i) **HTTP-first probe**: curl_cffi / tls-client with `socks5h://` (remote DNS) — reads
  status/headers/body signature to classify the block BEFORE spending a browser launch.
  Zero tokens, tiny footprint. ✓ active (curl-impersonate 2.9k pushed 2026-12-13).
- (ii) **Browser lane**: patchright (drop-in Playwright patch; fixes the CDP
  `Runtime.enable` leak — the main Chromium tell; docs recommend `launch_persistent_context`,
  `no_viewport`, no headless-shell, Xvfb instead). ✓ Apache-2.0, pushed today.
  Alternate lane: camoucat (ex-camoufox, patched Firefox — consistent engine-level
  fingerprint lies, SOCKS auth supported, per-context proxy) ✓ 14.7k MPL-2.0 pushed
  2026-12-15 — rename story still UNVERIFIED but the activity contradicts the scaffold's
  "maintenance mode?" worry.
- (iii) **Agentic tier** (browser-use / Stagehand) only for sites that defeat deterministic
  flows. ✓ browser-use 123.7k MIT, Stagehand 26.3k MIT — both pushed today.
- **Adaptive parsing**: Scrapling ✓ BSD-3 confirmed (109.6k) — stores multiple locating
  signatures per element, re-finds by similarity after layout drift, emits
  `NotFoundError` when nothing matches. Healing within a run only; cross-container
  signature store = our build.
- **Operating point (recommended): plan-compile + local reflexes.** Orchestrator LLM
  compiles a plan from a compact a11y snapshot (Playwright-MCP-style refs — the protocol
  uicheck already implements); deterministic executor runs it with zero tokens; a static
  policy table handles classified blocks; LLM is invoked only for unclassified states,
  low-similarity `LAYOUT_CHANGE`, or repeated same-class failures. Cost scales with
  novel sites/blocks (what a scout cares about), not steps×page-size. Per-step agent loops
  (browser-use style: element list per step → model picks action) pay tokens to *recognize*
  every block and break replay/audit. Stagehand's `observe()`→`act()` split is the closest
  public analog to goldfish; Osmedeus v5's ACP subprocess agents show the industry
  converging on plan/orchestrate above deterministic runners.
- **Signal vocabulary to standardize** (nobody ships it): `{DNS_FAIL, TCP_RESET, TLS_ERR,
  TIMEOUT_TTFB, TIMEOUT_SELECTOR, HTTP_403, HTTP_429, HTTP_5XX, CHALLENGE_JS,
  CHALLENGE_CAPTCHA(vendor), AUTH_WALL, GEO_BLOCK, SOFT_404, LAYOUT_CHANGE, CONTENT_EMPTY,
  NAV_LOOP}` each with confidence + evidence (status, headers, body_sig, screenshot_ref),
  plus `BUDGET{steps,bytes,ms,tokens}` and a terminal one-line `VERDICT`.
  Today: Crawlee has the most structured error handling (session error score,
  `ErrorSnapshot`); agent frameworks feed raw error strings to their model — the
  anti-pattern for us.

**Container/egress engineering (verified-shape pitfalls from the scaffold [H/M], to
re-confirm against current docs):**
1. Chromium proxy is launch-time → one lane = one browser = one container. Don't multiplex.
2. Chromium has no SOCKS user/pass auth → run a local no-auth forwarder (gost/microsocks/
   3proxy) chaining to the authenticated upstream; for tor lanes inject a unique SOCKS
   username per container for circuit isolation.
3. Chromium implicit proxy bypass for loopback/single-label hosts (`<-loopback>` needed);
   sealed netns makes bypass attempts fail closed — log them.
4. DNS leaks via Docker's embedded resolver (127.0.0.11 answers prefetch/mDNS) → seal the
   namespace: only the proxy port allowed, UDP/53 rejected otherwise.
5. WebRTC STUN ignores SOCKS → `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`
   + namespace UDP seal regardless.
6. `--disable-quic` (SOCKS + HTTP3 don't mix; JA3/JA4+H2 frames stay authentic end-to-end);
   never use TLS-terminating "scraping proxies" — they rewrite the fingerprint.
7. Background noise flags (`--disable-background-networking --disable-component-update
   --no-first-run --disable-sync --metrics-recording-only`); bake browsers into images.
8. Fingerprint coherence: fonts (incl. Cyrillic) + TZ + locale + browserforge identity +
   exit geo must agree; a RU exit with en-US Chrome and no Cyrillic fonts is a bot signal.
   RU traffic is Chrome-dominant → default lane Chromium-family; Firefox-family
   (camoucat) for tor lanes / high-friction targets.
9. Sandbox/shm: `--no-sandbox` or seccomp profile; `/dev/shm` ≥ 1GB or
   `--disable-dev-shm-usage`.
10. **Leak canary at container start, fail closed**: IP-echo via fetch + WebRTC ICE probe +
    canary DNS resolve, all must match the proxy exit. This is the enforceable version of
    our "single proxy port" requirement.
Detection harness as lane health-check: brotector/CreepJS/Sannysoft/tls.peet.ws per image
build (stealth-layer regression tests).

### C2 Anti-block orchestrator + C6 captcha (from failed researcher — UNVERIFIED skeletons)
- Control loop: `fingerprint (passive first) → classify block → pace per host+lane → solve
  async → escalate → feed outcome back`.
- Block taxonomy (9 classes): transport/DNS block, geo/ASN block, hard 403, 429 rate limit,
  JS challenge, captcha interstitial, soft content poisoning (200-but-wrong), shadow-ban,
  auth wall — each with response + escalation path. No OSS standardizes this vocabulary →
  build it (it becomes our verdict vocabulary for the goldfish executor).
- Passive vendor signals (verify current): Cloudflare (cf-ray/cf-mitigated/__cf_bm),
  DataDome (datadome cookie), Akamai (_abck/bm_sz), HUMAN (_px*), Imperva (visid_incap_*),
  Yandex SmartCaptcha (smartcaptcha.yandex.net). **RU vendors (DDoS-Guard, StormWall,
  Qrator) signature coverage in wafw00f unknown → likely our build.**
- Pacing: AIMD per-host budgets + token bucket; honor Retry-After/Crawl-delay; accelerate
  where no protection detected, humanize where detected. Human-like behavior: ghost-cursor +
  browserforge fingerprints + patchright; which behaviors actually matter needs benchmark
  reading (UNVERIFIED).
- Captcha async pipeline: pre-solve predicted types into a token store keyed by
  (site, type, sitekey, exit IP, UA, fingerprint); TTL-aware (reCAPTCHA ~120s, Turnstile
  ~300s — verify); never block the crawler — park URL with deadline; verify token acceptance
  per solver; operator minting = human solves in a browser egressing the SAME lane so the
  cookie is exit-IP-consistent. Critical assumption to verify: clearance cookies bound to
  exit IP/UA/TLS → commercial solvers may mint cookies unusable from our lanes; sticky
  non-tor lanes preferred for solve-requiring sites.
- Tools: commercial APIs (2Captcha/RuCaptcha, CapSolver, Anti-Captcha, YesCaptcha) — pricing/
  latency/Yandex support UNVERIFIED; OSS: ddddocr (image), hcaptcha-challenger,
  FlareSolverr (JS challenge relay, RU-vendor coverage unknown).

### C4 Structure + C5 fingerprint + C7 delta
(Full merged detail with per-tool tables and the draft SQL dossier model:
`research/structure-fingerprint-delta-scaffold.md`.)

- **Pre-flight (no target contact)** — aggregator to build: crt.sh cert history,
  Wayback CDX (the `digest` field = free multi-year per-URL change timeline), Common
  Crawl index, Shodan InternetDB (keyless: ports/cpes/vulns per IP), urlscan.io
  (passive DOM/tech/screenshots), subfinder, gau. Passive-first staging is the
  field norm (Amass, reconFTW).
- **Structure**: katana as primary (only crawler with edge-provenance JSONL:
  source→endpoint+tag+attribute); jsluice for JS endpoints; protego for robots;
  ffuf/feroxbuster strictly opt-in, budget-capped, 404-calibrated. Build: route-pattern
  miner (typed path tokens, pagination flags incl. Bitrix `PAGEN_1`), persisted site
  graph with anchors, self-describing-endpoint harvester (openapi.json, wp-json,
  build manifests; RU: OpenCart `route=`). SPA reference model: Crawljax state-flow
  graph; ZAP sites tree for persistence shape.
- **Fingerprinting**: httpx `-tech-detect`/wappalyzergo baseline (headers+body only —
  recall limited), WhatWeb aggressive probes, nuclei tech templates selective; Wappalyzer
  OSS repo defunct (dataset commercial — license check before vendoring rules). Build:
  bundle-level extraction (source maps → npm deps + versions → release dates),
  deployment fingerprint (sorted hashed-asset names; change = new deploy), counter
  pivots (Yandex Metrica/GTM/LiveInternet IDs cluster related sites), detector_run
  bookkeeping (absence of a tech is evidence only if the detector ran), CPE join key
  to CVE feeds. Versions = evidence with confidence, never facts.
- **Delta**: SQLite WAL as system of record; content-addressed blobs (sha256);
  DuckDB read-only sidecar; Postgres only for concurrent writers (RU stemming gap in
  SQLite FTS5 → trigram). Delta ladder: conditional GET → raw-body hash →
  normalized-HTML hash → main-content hash (trafilatura/justext) → block-level diff →
  change classification. WARC = optional cold tier for high-value targets only;
  SingleFile snapshots as felixCore evidence artifacts. Four-state page status
  (not-visited / unchanged / changed / gone); visit = first-class entity;
  first_seen/last_seen SCD semantics; unchanged page costs one snapshot row.
- **Container boundary (important principle):** untrusted tools never touch the DB —
  each box emits an append-only JSONL bundle (tool name+version+digest, results);
  host-side process validates and ingests. Fits the box+proxy posture exactly.

### C3 Fail-fast (industry shape)
- Staged checkpoints: after each stage assert "the artifact we planned exists and passes
  sanity" (e.g. ≥N URLs, ≥1 fingerprint hit, structure graph non-trivial) else abort/replan
  — same philosophy as our lean-worker deadlines and uicheck `check run` (attempts + write
  guard + second route). UNVERIFIED dedicated tools; likely hand-rolled in the orchestrator.
- Heartbeat + watchdog per box: no progress signal in T minutes → kill box, mark run, retry
  plan variant (this also bounds runaway browsers).

### C8 felixCore integration
- Evidence-linking pattern validated by CVEngine (findings carry the proving
  request/response) and redamon (append-only audit trail). Shape: engine emits typed
  evidence bundles (snapshot WARC/SingleFile + extracted claims + provenance: URL, lane,
  tool, tool version, box id) → felixCore ingest as claims with evidence. Engine must stay
  masking-law clean (target names masked in tracked artifacts).

### Missing subsystems (the 8 → full map)
(Full merged map with U1–U13 / S1–S9 / D1–D4 rankings, sandbox mechanisms, module-contract
YAML and the verification checklist: `research/missing-subsystems-scaffold.md`.)

Must-have additions:
1. **Policy/RoE gate** (redamon pattern; hunting-brief §0 as first-class): per-target
   scope, allowed lanes, rate caps, legal-gate checklist BEFORE any run; engine refuses
   to start without a policy match. Authority reference (RoE hash / scope snapshot) with
   expiry; active tiers sealed until valid.
2. **Box runtime + egress chokepoint** (our hard req): per-run `docker network --internal`
   (no NAT → raw sockets have no path) + nftables kill-switch (per-run chain + global
   panic chain at priority −400, covering the proxy's own egress bridge) + mitmproxy as
   the single egress port (full-audit profile for tools with baked CA; **metadata-only for
   the browser** — decrypting would replace its TLS fingerprint) + leak canary fail-closed
   + remote DNS at the exit. Trust domains: secrets never reach T2; tools get dummy keys,
   the proxy injects real ones per allowlisted host.
3. **Module contract** for untrusted tools: capability+risk manifest (network/filesystem/
   identities), ro-input/wo-output, fixed exit codes → no-retry/retry/escalate, heartbeats
   synthesized from proxy activity (works for arbitrary tools), digest-pinned images,
   `destructive` requires per-run human approval; LLM sees only annotated tool cards.
4. **Lane-aware identity store**: cookies/tokens keyed by exit IP + UA + fingerprint;
   **untrusted tools never receive identities** — only the in-house browser executor,
   injected per run by the broker (sops+age vault).
5. **Evidence capture with integrity** (U5): screenshot + HAR + SingleFile + hashed
   manifest (tool version, config hash, exit IP, run id); hash-chain per engagement;
   PROV-O entities + STIX 2.1 observables fit the felixCore claim graph.
6. **Observability** (U6): OTel trace per run, spans per tool call; only the broker is
   instrumented; boxes get stdout/artifacts only; VictoriaLogs + Jaeger solo-scale.
7. **Alerting/digest/approval** (U7): ntfy self-hosted, topics per engagement; 4 classes:
   severity page, approval request with buttons (captcha minting, destructive unlock),
   daily digest, dead-man's alert.
8. **Fail-fast as implemented** (C3 hardened): policy gate → environment probe (exit geo,
   DNS leak, clock skew) → canary run (≤5 URLs / 2 min with assertions) → ramp with abort
   on block signals → steady state with progress heartbeats (stall ≠ timeout) + cost meters.
9. **Normalization** (U8): URL canonicalization + IDNA + charset (WINDOWS-1251!) +
   boilerplate + content hash — precondition for deltas.
10. **LLM gateway** (U9): model routing + token budgets + **prompt-injection gate**
    (crawled content is adversarial: spotlighting/quoting, capability tagging, classifiers).

Should-have: asset expansion beyond the web host (gated), secrets scanning (cheap),
tech→CPE→CVE/KEV/EPSS correlation, per-source calendars, data lifecycle/retention (PII,
152-FZ), RU/EN routing, visual diffing.
Decide explicitly: **OOB callbacks — nuclei phones home to ProjectDiscovery `oast.*` by
default** (third-party egress!) → self-host interactsh or `-ni`; DNS callbacks bypass the
HTTP proxy entirely.
Defer: full WARC stack, microVM fleet, standalone policy server (OPA/Cedar), report
generation (felixCore consumes).

## 4. Recommended composition (DECIDED 2026-12-16 — see base-evaluation.md)

- **Base: Osmedeus v5 community core (MIT, Go)** — workflow brain (YAML modules/flows,
  decision routing), schedulers/events for scouting cadence, `llm` json-schema steps =
  goldfish plan compiler, `agent`/`agent-acp`(→OpenCode) as heavy mode, Docker runner
  ephemeral boxes, TG/webhook notifications, REST/UI dormant. Extended, not forked;
  pinned v5.x; our extensions stay in our repo via runner/executor/function registries.
- **karton: NOT adopted** — second queue/artifact store would duplicate Osmedeus
  distributed mode; kept as reference for task-header routing and artifact semantics;
  revisit only if a worker-fleet fan-out need appears (Artemis-style).
- **Build on top (v1):** box isolation profile (sealed lane network + nftables
  kill-switch + mitmproxy chokepoint + leak canary — the enforcement for our single-proxy
  requirement; Osmedeus "sandboxed execution" claim is Docker-only and never trusted),
  policy/RoE gate, block classifier + verdict vocabulary (captcha: simple→solve,
  hard→report), dossier store + felixCore emitter (boxes emit JSONL, never touch DBs),
  lane-aware identity store, RU module pack, cost ledger.
- **Embed (inside boxes):** curl_cffi/tls-client (plain fetch), patchright or camoucat +
  browserforge + ghost-cursor (browser), Scrapling (adaptive parsing), katana/httpx/nuclei/
  wafw00f/cdncheck (recon), trafilatura (content), SingleFile/WARC (evidence), trufflehog
  (secrets), ddddocr + commercial captcha APIs (solving), mihari pattern (watch).
- **License watch:** AGPL family (BBOT, nodriver, SingleFile, browsertrix, trufflehog)
  fine internally; quarantine from any future productized dist.

## 5. Block taxonomy + async token pipeline (drafts to harden)
See §3 C2/C6; keep as working spec skeleton in the design doc when research completes.

## 6. Environment defects found during research
1. **lean-worker-guard blocks all subagent tool calls** — child sessions are spawned
   without an absolute runDir in metadata; every tool (websearch/webfetch/shell/read/…
   ) is refused. **All 5 researchers died on it**; the workaround (research in the parent
   session) worked, and 4 of the 5 still returned detailed scaffolds (archived in
   `research/`). Needs filing to the lean-worker/sessionctl track.
2. **websearch integration returns "cancelled"** in this session — deep web search
   unavailable; GitHub API + raw fetches were the fallback.

## 7. What is still UNVERIFIED (next research round — needs working websearch or fixed subagents)

Full lead lists with confidence tags live in `research/*.md`. Highest-value items:
- Captcha: pricing/latency/success per API (2Captcha/RuCaptcha, CapSolver, Anti-Captcha,
  YesCaptcha); Turnstile + Yandex SmartCaptcha support; token TTLs; **exit-IP binding of
  clearance cookies** (decides whether commercial solvers are useful at all from our lanes).
- RU protection vendors: DDoS-Guard/StormWall/Qrator detection signatures (wafw00f/nuclei
  coverage), FlareSolverr coverage against them, Yandex Crawl-delay behavior.
- Human-behavior benchmarks 2024–2026: which signals actually move detection scores.
- Browser stack docs to confirm: Playwright per-context proxy matrix (Chromium vs Firefox),
  SOCKS auth gaps, `<-loopback>` bypass rules, patchright best practices, camoucat rename
  story + maintenance, Scrapling current API, headless-shell detection status.
- Evidence claims (arXiv ReWOO / Plan-and-Act / Complexity Trap) before citing anywhere.
- Osmedeus v5 "sandboxed execution" claim + ACP subprocess details; karton internals.
- microsandbox maturity for browser workloads; gVisor+Chrome friction status.
- Wappalyzer rules license (vendoring); ObserverWard/FingerPrintHub RU/CMS coverage;
  jsluice maintenance; Wayback CDX rate limits; Shodan InternetDB keyless status.
- CVEngine / redamon architecture docs (evidence model, RoE gate, approval loop) —
  directly reusable patterns for our policy gate and felixCore emitter.
- Captcha-solver SDKs for async job patterns; operator-minting UI prior art
  (MediaCrawler archived 2026-12 — check forks).

## 8. Next steps
1. Operator grill: base-own-thin-core vs extend Osmedeus/karton; runtime choice
   (containers vs microVM); orchestrator operating point (goldfish default).
2. Finish unverified list (§7) — needs working websearch or fixed subagent spawning.
3. Then: architecture doc → module contract spec → delegated build (writer→tests→review).
