# Architecture — target-scout (v0, 2026-12-16)

Status: **draft v0** synthesized from `brief.md` (hard requirements, the 8 components),
`base-evaluation.md` (decision record D1–D7), the research scaffolds
(`docs/research/`), and the inherited lab-engine laws (securityLabs ADR 0003–0009,
D6). Derives from the decision record — where this doc and the record disagree, the
record wins and this doc gets fixed. Pending the operator's pass; then it becomes the
working authority the module-contract spec and the vertical slice derive from.

## 1. System shape (D6 core image, instantiated)

```
        DESK (trusted plane, T0)
┌───────────────────────────────────────────────────────────────┐
│  Osmedeus v5 (Go, stock)        slotctl (.NET, exists)        │
│   workflows · scheduler ·        admission: scope, detection  │
│   decision routing · DB          budget, freeze, leases       │
│        │ hooks (pre/post)              ▲                      │
│        ▼                               │ 0700 unix-socket      │
│  box broker (.NET, NEW) ───────────────┘                      │
│   lane provision · nftables ·    dossier ingest (.NET, NEW)   │
│   mitmproxy lane · canary   │   ← JSONL bundles from boxes    │
│        │                    │   dossier SQLite + blobs        │
│        ▼                    │   felixCore emitter (.NET, NEW) │
│  LANES (T1) ────────────────┘   → felixCore store (claims)    │
└───────────────────────────────────────────────────────────────┘
         │ one egress per lane                    ▲ JSONL + artifacts
         ▼                                        │ only
┌─── BOX (T2, untrusted) ────────────────────────────────┐
│ Osmedeus runner (docker/podman, --rm, sealed netns)    │
│  · tool containers: nmap-class, katana, httpx, nuclei  │
│  · browser executor (our Python image: patchright +    │
│    curl_cffi + camoucat + browserforge + gost)         │
│  everything exits via the lane's mitmproxy — or not    │
│  at all (kill-switch)                                  │
└─────────────────────────────────────────────────────────┘
         │
         ▼
   T3 upstream exit (tor / chisel / VPS lanes — untrusted observer)
```

Reading: Osmedeus is the **workflow stem** — it owns cadence, ordering, decision
routing and run state, and nothing else. Everything that touches targets lives in a
box; everything that touches truth lives on the desk. Our Go code is zero (D7): every
arrow Osmedeus needs is a documented hook, `runner_config`, or bash/function step.

## 2. Trust domains

| Domain | What lives there | Talks to |
|---|---|---|
| **T0 desk** | Osmedeus control plane, slotctl, box broker, dossier ingest, emitter, identity broker, LLM gateway | each other over 0700 unix sockets / localhost |
| **T1 lane** | per-lane mitmproxy chokepoint, local SOCKS forwarder, brokered tokens, MITM CA key | T0 (provisioned by broker), T2 (its boxes), T3 (upstream exit) |
| **T2 box** | untrusted tools + hostile page content + our in-box executor code (ours, but hostile-context) | T1 only — single egress, else nothing |
| **T3 exit** | tor exits / VPS egress / commercial proxies | the internet |

Invariants (hard requirements 1–3 + §8 of base-evaluation, now law):
- Secrets flow T0 → T1 only. **Tools run with dummy API keys; the T1 proxy injects
  real ones per allowlisted host.**
- **Untrusted tools never touch a database** — results leave a box only as an
  append-only JSONL bundle + artifacts (§7).
- **Untrusted tools never receive identities** — only the in-house browser executor
  holds credentials, injected per run by the identity broker (sops+age vault).
- Engine DB (Osmedeus SQLite) holds **operational state only** — workspaces, runs,
  schedules. No target facts (base-evaluation §6 rule).
- The engine's own claims about isolation are never trusted (D4) — enforcement is the
  broker's network setup, verified by the leak canary.

## 3. Box lifecycle (the broker sequence)

Every Osmedeus module run inside a box goes through the broker (hooks + `runner_config`):

1. **pre_scan hook** (bash/function step) → box broker:
   `provision(run_id, module_contract)`.
2. Broker asks slotctl (unix socket): policy match? detection budget left? lease?
   No → refuse-to-run, workflow gets a structured refusal (audit trail in slotctl).
3. Broker prepares the lane: rootless podman network `--internal` (no NAT) +
   nftables chain for the run + mitmproxy container (profile per module contract:
   full-audit for tools / metadata-only for the browser) + leak canary + resource
   caps. Prints `runner_config` fragment (network, extra_args) to stdout; the
   workflow passes it to the runner.
4. Box runs. Broker watches: proxy-activity heartbeat (stall detection — works for
   arbitrary tools), block-class counters (breaker windows keyed by target+exit),
   budget meters.
5. Box exits by fixed exit codes (module contract); bundle lands in the out-mount.
6. **post_scan hook** → broker: tear down lane, flush chain, seal bundle custody
   hash, report counters to slotctl ledger.

Failure at any point is **fail closed**: no lane = no run; canary leak = kill-switch
(nftables drop, hook priority −400, covers the proxy's own egress bridge too); egress
lives on a lease the broker must refresh.

## 4. Network topology (per lane)

- **Transport**: gost/microsocks local no-auth forwarder chaining to the authenticated
  upstream (Chromium lacks SOCKS auth; tor lanes get a unique SOCKS username per
  container for circuit isolation). sing-box licence checked before adoption (backlog).
- **DNS**: none reachable from T2; resolution happens remotely at the exit (CONNECT
  carries the hostname). Docker's embedded resolver is sealed with the netns; DoH is
  allowed only through the proxy and host policy is enforced at the CONNECT layer +
  CIDR rules for IP-literals.
- **MITM profiles**: full-audit (CA baked into tool images; CA key lives only in T1)
  for tools that honor proxy CA env; **metadata-only for the browser** — decrypting
  would replace the browser's TLS fingerprint with mitmproxy's. Browser detail comes
  from its own HAR/trace instead.
- **Kill-switch ladder**: tool TERM/KILL → container kill → per-run nftables REJECT →
  global panic chain (drop, priority −400) → orchestrator pause. Breaker state lives
  in the broker only (sliding windows keyed by target+exit counting
  403/429/captcha/5xx).
- **Tiers**: A = rootless podman, sealed netns, hardened flags, cap-drop ALL,
  read-only fs, pids/mem/cpu caps (default). B = disposable KVM/libkrun VM inside the
  toolbench stand for raw-socket / real-Chromium-sandbox needs. C = the LLM agent's
  own shell commands under bwrap/nsjail through the same proxy.
- Spec-time checks (§9 of base-evaluation) still open: rootless netns nftables
  placement, netavark↔nftables interplay, rootful-podman-in-toolbench alternative.

## 5. Component → construct mapping

The 8 components (brief) + the must-have gaps (missing-subsystems U1–U13) mapped onto
Osmedeus constructs vs our builds. "Construct" = what stock Osmedeus gives; "our
build" = what we add and where it runs.

| # | Component / gap | Osmedeus construct | Our build | Runs in |
|---|---|---|---|---|
| C1 | Browser engine | `bash` steps invoking the executor in the box image; `runner_config` for the lane | snapshot→ref→deterministic-action executor (uicheck protocol ported to Python); patchright default Chromium lane, curl_cffi HTTP-first, camoucat second lane, browserforge identities; block signals as structured stdout lines | T2 (our image) |
| C2 | Anti-block orchestrator | flow + **decision routing** (`switch/case → goto`) + scheduler | block classifier (function step) + static reflex table (YAML) per class; LLM only on unclassified states; pacer honoring Retry-After per host+lane | T0 (flow) + T2 (classifier) |
| C3 | Fail-fast | scheduler, run-state export, module timeouts | 5-stage ramp: policy gate → environment probe (exit IP geo, DNS leak, clock skew) → canary run (≤5 URLs / 2 min, asserts) → ramp with abort-on-block → steady state with heartbeats + cost meters | T0/T1/T2 |
| C4 | Site structure | katana/httpx as tool modules; `assets.new` / `db.change` event topics for rescouting | route-pattern miner + persisted site graph + self-describing-endpoint harvester — in the **dossier ingest** (host-side, .NET) | T2 (tools) + T0 (miner) |
| C5 | Fingerprint | httpx `-tech-detect`, nuclei tech templates, WhatWeb as modules | detector-run bookkeeping + evidence/confidence model + bundle-level version extraction (source maps) — in dossier ingest; version-precision ladder | T2 + T0 |
| C6 | Captcha | scheduler (async queues), webhook/TG notifications | async token pipeline: tokens keyed by (site, type, sitekey, exit IP, UA, fingerprint), TTL'd, parked URLs never block; simple → solve (ddddocr-class, lane-consistent), hard → operator queue (D3); operator mints on the SAME lane | T0 (identity broker) + T1 |
| C7 | Delta storage | snapshots (workspace ZIP) as portable export | **dossier store** (SQLite WAL + content-addressed blobs): visit entity, four-state page status, delta ladder (conditional GET → raw hash → norm hash → content hash → block diff → change kinds), detector_run for valid negatives | T0 |
| C8 | felixCore integration | — | felixCore emitter: verified dossier facts → evidence bundles → felixCore claims; the engine's only fact sink | T0 |
| U1 | Untrusted runner | docker runner + `runner_config` (network/extra_args), pinned digests | sealed box profile: broker-provisioned lane + leak canary + caps (D4) | T1/T2 |
| U2 | Policy/RoE gate | pre_scan hook as function step | **slotctl** over the ADR-0011 unix-socket seam: scope check, lane allow-list, rate caps, authority reference (RoE hash / scope snapshot), expiry; active tiers sealed until authority valid | T0 |
| U4 | Kill switch / dead-man | — | broker-owned nftables ladder + breaker windows + dead-man's check-in (pause all if operator absent N days) | T0/T1 |
| U5 | Evidence custody | run artifacts | bundle manifest: SHA-256 per artifact + tool version + config hash + exit IP + run id + UTC; hash-chain per engagement; custody seals via felixCore machinery | T0 |
| U6 | Run tracing | run state + event logs | one run = one trace, one tool call = one span — **only the broker/ingest are instrumented**; untrusted tools yield stdout/stderr/exit/artifacts | T0 |
| U7 | Alerts/digest | TG + webhook notifications | four message classes: page (severity), approval request with action buttons, daily digest, dead-man's alert | T0 |
| U8 | Normalization | — | ingest-side: URL/canonicalization, IDNA, charset (WINDOWS-1251/KOI8-R), boilerplate strip (trafilatura→justext), content hash | T0 |
| U9 | LLM gateway | `llm` step per-step provider override; `agent`/`agent-acp` heavy tiers | gateway in front of providers: model routing, token budgets, prompt-injection gate (spotlighting, capability tags, classifier, human approval for destructive); configured via `OSM_*` env overrides, never in settings files | T0 |
| U10 | Identity vault | — | identity broker: sops+age vault; identity = exit IP + UA + fingerprint triple; broker injects per run, browser executor only | T0 |
| U11 | Passive pre-flight | scheduler (cron per source class) | preflight aggregator module (crt.sh, Wayback CDX digest timeline, Shodan InternetDB, urlscan, subfinder) → one structured dossier section; active run verifies | T2 (light) |
| U13 | Secrets/exposure | nuclei exposure templates, trufflehog-class modules | cheap module pack; `--only-verified`-style egress calls are a policy decision in slotctl | T2 |

## 6. Control loop (goldfish, D5)

Pipeline per visit: `preflight → plan → probe → fingerprint → crawl → snapshot →
derive → diff → emit` (structure-fingerprint scaffold §Pipeline shape).

- **Plan** = an `llm` step with `response_format: json_schema` compiling a typed,
  replayable plan (seeds from Wayback/CC/sitemap/robots + route patterns + budgets).
  Executors stay deterministic and token-free.
- **Reflexes before tokens**: the block classifier (anti-block scaffold taxonomy:
  transport / geo / hard-403 / 429 / JS-challenge / captcha / poisoning / shadow-ban /
  auth-wall) maps to a static response table handled by decision routing at zero
  tokens; the LLM is invoked only at plan-compile and on unclassified states.
- **Async captcha pipeline**: park the URL with a deadline, mint in the background
  (or operator queue), inject, verify acceptance, record per-solver outcome. The main
  flow never blocks (D3).
- **Heavy mode** (`agent` / `agent-acp` → OpenCode) reserved for genuinely novel
  states, always behind the U9 gateway's budgets.
- **Cadence** per source class: cron / event (`assets.new`, `db.change`) / watch
  triggers native to Osmedeus; per-target detection budget consumed through slotctl.

## 7. Data flow & custody

```
box (T2) ──append-only JSONL bundle + artifacts──▶ ingest (T0)
  bundle = records + manifest{tool, version, config-hash, exit-ip, run-id, utc, sha256s}
ingest: schema-validate → normalize (U8) → custody-hash → dossier SQLite + blobs
dossier: visits, pages, route_patterns, snapshots, edges, detector_runs,
         tech_observations, deltas, evidence_links (scaffold data model, to be
         confirmed as the dossier spec)
emitter (T0): verified facts → felixCore evidence bundles → claims + evidence
```

- Boxes write only to their out-mount; ingest is the single writer to the dossier.
- Every observation carries `observed_at` semantics per visit; absence of a tech is
  evidence only when `detector_run` shows the detector ran on that scope.
- felixCore inheritance (D6): dossier + felixCore = the knowledge cycle; the emitter
  contract (claim types, bundle format) is the joint spec with the felixCore repo
  (backlog).
- The dossier data model in the scaffold is a **draft** — its SQL becomes the dossier
  spec after the ingest contract settles.

## 8. Process inventory

| Process | Language | Status | Notes |
|---|---|---|---|
| Osmedeus v5 | Go (upstream) | stock, pinned v5.x | zero patches (ledger) |
| slotctl | .NET | exists (securityLabs) | admission seam |
| box broker | .NET | to build | execution choke point for box lanes, **modeled on `egressd`** — the execution daemon of the egress lifecycle service (ADR 0011/0012 pattern: admission vs execution over the 0700 unix-socket seam, Zone-A CLI as the contract boundary). Working authority: `~/Repository_v2/sy11a_egressctl/docs/specs/egress-lifecycle-tool.md` (§4.3 anomaly events, §10 lease protocol) + its ADRs 0001–0008; topology law: `sy11a_securityLabs/docs/adr/0011-two-desk-choke-points.md` and `0012-egress-lifecycle-implementation-topology.md`. NOT a copy of the `egressctl` CLI — egressctl is the umbrella repo whose CLI surface stays the stable contract; the box broker is a sibling daemon for box lanes, joined later as an additional consumer of the same seam (per the securityLabs integration contract) |
| dossier ingest (+ miner/normalizer) | .NET | to build | single dossier writer |
| felixCore emitter | .NET | to build | contract with felixCore repo |
| identity broker | .NET | to build | sops+age, per-run injection |
| LLM gateway | .NET | to build (scope U9) | in front of providers |
| box images | Python + Go binaries | to build | our executor code in-image |
| workflow packs | YAML | to build | modules/flows/fragments |

## 9. Explicitly not decided here

v1 scope cut (which components first — operator), box location (desk vs VPS lanes),
felixCore emitter contract, podman netns mechanics, nuclei OAST route, LLM gateway
scope, sing-box adoption, Go toolchain on the desk. All tracked in
`docs/backlog.md`; each lands as a decision-record entry or its own spec when ruled.

## 10. Decision D8 (recorded here, appended to the record)

**D8 — Trust domains and data boundary** (derived from hard requirements + D4 + D6;
operator pass pending): the four-domain model of §2 with its three invariants
(dummy keys + proxy injection; no DB access from boxes; identities only via the
identity broker) is the engine's structural law. Everything in this doc that touches
secrets, identities, or target data is a consequence of D8 and changes only by a new
decision-record entry.
