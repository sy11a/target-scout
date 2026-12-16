# Base evaluation — Osmedeus v5 vs karton (2026-12-16)

Operator decision context: prefer extending a recognized solution over a hand-rolled core,
if it fits our goals; analyze redundant features and whether they pay off later.
Sources: Osmedeus docs read live today (architecture, runners, LLM/security/premium pages);
karton README; GitHub API activity (§2 of market-landscape.md). Nothing here relies on the
blocked subagent scaffolds.

## 0. Verdict

**Base = Osmedeus v5 (community/MIT core), extended with our "box" isolation layer.
karton = pattern reference only, not adopted.** Osmedeus is recognized in the recon/bug-
bounty community (6.7k stars, active single maintainer, BlackHat-era lineage), karton is
the production standard of CERT.pl pipelines (nation-scale via Artemis) — both are
"recognized in their niches", neither is a universal standard. The fit decides:
Osmedeus gives us the whole control plane (workflow brain, schedulers, decision routing,
LLM steps incl. our goldfish shape, ephemeral Docker runs, notifications) in one MIT Go
binary, and its extension points (custom runners, step executors, functions) map 1:1 onto
what we must add. karton solves a different problem (artifact-routing message bus for
analysis microservices) and would duplicate the queue we already get from Osmedeus.

## 1. What Osmedeus v5 gives us (verified from docs)

- **Workflow brain**: YAML modules/flows/fragments; 8 step types (bash, function, parallel,
  foreach, remote-bash, http, llm, fragment-step); `pre_condition`, `on_success/on_error`,
  hooks, decision routing (`switch/case → goto`, `goto: _end`) — this IS the "local
  reflexes" tier of the goldfish model, declaratively.
- **Goldfish landing zone**: `llm` step with `response_format: json_schema` = plan
  compiler (LLM returns a typed plan, executor stays deterministic); per-step provider
  override (ollama supported); `agent` step = heavy mode (planning stage, memory
  persist/resume, sub-agents, stop conditions, **token accounting in exports:
  `agent_total_tokens` etc.**); `agent-acp` step can spawn **OpenCode** (and Claude Code,
  Codex, Gemini) as a subprocess — our desk orchestrating session can literally be a step.
- **Ephemeral boxes**: Docker runner default = `docker run --rm` per step/module;
  `runner_config`: image / volumes / environment / `persistent: false` / `network` /
  `extra_args`. Per-step docker (remote-bash) for hybrid modules. Pinned-tag guidance.
- **Scouting cadence**: scheduler with cron / event / watch / manual triggers; event topics
  `assets.new`, `vulnerabilities.new`, `db.change`, `webhook.received` — event-driven
  rescouting (new asset → rescout pipeline) is native.
- **Plumbing**: SQLite/Postgres DB (workspaces/assets/vulnerabilities), workspace layout,
  fragments + linting, snapshots (workspace ZIP export/import), run-state export,
  80+ Goja functions, notifications (Telegram + webhooks — our digest channel), REST API
  + Web UI (kept firewalled), Nix-based reproducible install option.
- **Extension points** (documented): custom **Runner** (`Setup/Execute/Cleanup/Type/
  IsRemote` — a "box" runner is a small Go file), custom **step executors** (plugin
  registry), custom functions, CLI commands, API endpoints. Usable **as a Go library**.

## 2. Fit matrix vs our hard requirements

| Requirement | Osmedeus out of the box | Gap → our build |
|---|---|---|
| Untrusted-by-default tools | Ephemeral containers, per-step isolation, ro-mount guidance | **Sealed box profile**: dedicated docker network with only the proxy path + host nftables kill-switch + entrypoint leak canary (fail closed); checksum-pinned images; no DB access from boxes (results leave as files/exports — native here) |
| Short-lived box, no state | ✓ default (`--rm`, `persistent: false`) | — |
| Single egress = our proxy port | ✗ nothing built-in (docs' "sandboxed execution" = Docker only; security page admits it runs arbitrary commands, same class as Jenkins/Actions) | The **box runner / network profile** above; `extra_args` + custom runner make this clean to add without forking |
| Goldfish operating point | ✓ `llm` json-schema plans + decision routing reflexes; `agent`/`agent-acp` as optional heavy tiers; ACP→OpenCode | Block-taxonomy classifier as function/step feeding decision routing; our verdict vocabulary |
| Scouting cadence (per-source class) | ✓ cron/event/watch + dedup + delayed queues | Cadence config per source class — pure YAML work |
| felixCore evidence sink | Neutral (its DB is scan-oriented) | Host-side ingest of JSONL bundles → dossier SQLite → felixCore emitter (no claims in Osmedeus DB) |
| RU+EN specifics | Neutral | RU fingerprints, route-pattern miner, RU pattern pack — our modules |

## 3. karton evaluation

What it is: Redis (task queue) + S3/MinIO (artifact store) + `karton.system` dispatcher;
Python consumers declare header filters (type/kind/platform), emit Tasks with named
Resources; dashboard; classifier/router pattern; built for malware-analysis pipelines
("works in every microservice-oriented project"). Artemis proves container-per-module at
nation scale on top of it.

- **Redundant with Osmedeus distributed mode**: second Redis queue, second artifact store,
  second dashboard. No workflow brain of its own (no decision routing, no cron-of-plans,
  no LLM steps) — we would rebuild Osmedeus's core value on top of it.
- **What karton has that Osmedeus lacks**: declarative per-task header routing with
  bind/versioning + GC, task retries/consumer acknowledgements as first-class, artifact
  handles (named S3 resources) inside tasks, MWDB-class reporter pattern.
- **Verdict**: not the base. Keep as reference for (a) task-header semantics if our
  internal task model needs routing, (b) future evolution: if the crawler/classifier fleet
  ever grows beyond Osmedeus distributed mode (many parallel small workers with artifact
  fan-out), karton is the substrate to adopt then — in boxes, behind one Osmedeus module.

## 4. Redundancy analysis — Osmedeus features vs our needs (operator's question)

| Feature | Now | Later |
|---|---|---|
| Cloud provisioning (DO/AWS/GCP/Linode/Azure) | redundant (our VPS + lanes) | **useful**: elastic heavy scans; cost controls + auto-cleanup already built |
| Redis master/worker distributed mode | redundant (solo desk) | **useful**: VPS fleet fan-out for big sweeps |
| REST API + Web UI | redundant (operator via CLI/lean-worker) | **useful**: ops dashboard, webhooks from uicheck/sessionctl |
| SARIF import (semgrep/trivy/bearer/kingfisher) | redundant | **useful**: SAST on scouted repos → felixCore evidence |
| Language detection (26+) | redundant | marginal later (repo triage) |
| Nmap integration + XML→JSONL→DB | redundant now (web-first) | **useful**: network/port expansion of component 5 |
| S3-compatible artifact storage | redundant (local blobs) | **useful**: blob tier offload, multi-node |
| Snapshots (workspace ZIP) | redundant | **useful**: evidence archiving, target dossiers portable |
| Nix-based installs | redundant | possible: reproducible box images |
| Tmux / TypeScript-Bun / Goja functions | mostly redundant | Goja functions = glue inside workflows (accept); tmux/TS unlikely |
| TG notifications + webhooks | **useful now** (digest channel) | — |
| Event scheduler + dedup | **useful now** (scouting cadence) | — |
| Premium curated workflows/tools (donation-gated) | not needed | not needed — conflicts with untrusted-by-default; core stays MIT, no feature we rely on is premium-gated (LLM steps, runners, scheduling are in the MIT core) |

Net: the "excess" is mostly capacity/ops features that are dormant weight, not hazards —
they activate when we scale out, and none of them conflict with our isolation posture.
The genuinely never-needed part is the premium content and (arguably) tmux/TS glue.

## 5. Gaps to build on top of Osmedeus (v1 scope)

1. **Box isolation profile** — sealed docker network per lane + nftables kill-switch on
   host + mitmproxy chokepoint (the single egress port) + leak-canary entrypoint
   (fail closed); implemented as `runner: box` custom runner or docker `runner_config`
   (network + extra_args). The one place our hard requirements touch the engine.
2. **Policy/RoE gate** — pre-run step (function executor): target scope check, lane
   allow-list, rate caps, legal-gate checklist (hunting-brief §0); refuse-to-run without
   policy match; append-only audit trail (redamon pattern).
3. **Block classifier + verdict vocabulary** — function/step wrapping the taxonomy
   (transport/403/429/JS-challenge/captcha/poison/shadow-ban/auth-wall/layout-change…)
   with confidence + evidence; feeds decision routing; simple-solve/report captcha policy
   (operator decision 2026-12-16).
4. **Dossier store + felixCore emitter** — host-side ingest of box JSONL bundles into the
   dossier SQLite (model draft in research/structure-fingerprint-delta-scaffold.md);
   emit evidence bundles to felixCore; masking-law clean.
5. **Lane-aware identity store** — cookies/tokens keyed by exit IP+UA+fingerprint.
6. **RU module pack** — protection fingerprints (DDoS-Guard/StormWall/Qrator), Bitrix/
   OpenCart/Tilda patterns, counter pivots.
7. **Cost ledger** — per-run tokens/bytes/escalations (agent steps already export token
   counts; persist them).

## 6. Risks / mitigations

- **Single maintainer** (j3ssie) + premium split → pin v5.x, keep all our extensions in
  our repo via documented interfaces (runner/executor/function registries), Go+MIT is
  forkable; worst case we own the fork.
- **Unauthenticated webhook URLs** → disable/protect; API never exposed (firewall).
- **Marketing claim "sandboxed execution"** ≠ our isolation bar → we never rely on it;
  our box profile is the enforcement, verified by the leak canary + detection-page tests.
- **Its assets/vulns DB** invites storing target data in the engine → rule: engine DB
  holds operational state only; evidence lives in dossier store + felixCore (masking law).

## 7. Decision record

- D1: Base = Osmedeus v5 community core; extend, not fork (operator direction + this eval).
- D2: karton not adopted; reference for task-routing/artifact semantics; revisit if a
  worker-fleet fan-out need appears.
- D3: Captcha policy: simple → solve (OSS first: ddddocr-class; lane-consistent), hard →
  report to operator queue (never block the crawl).
- D4: Isolation = our box profile on Osmedeus docker runner; engine claims never trusted.
- D5: Goldfish: `llm` (json-schema) plans + YAML reflexes; `agent`/`agent-acp` reserved
  for heavy mode.
- D6: Positioning (operator word 2026-12-16): target-scout = **concrete instantiation of
  the securityLabs lab engine** (`lab-engine-overview.md`, ADR 0003–0009), not a sibling
  branch. Core image: Osmedeus = the workflow stem inside toolbench; slotctl = admission;
  box broker = the desk-side egressd; dossier + felixCore = the engine's knowledge cycle,
  felixCore = the sink for verified facts; box tiers = the toolVM doctrine. Laws
  0003–0009 (slotctl leases, detection budgets, verification triad, blocks/configs/
  receipts, quarantine) are inherited, not reinvented.
- D7: Repo strategy (operator word 2026-12-16, evening): **fork-as-base** —
  `sy11a/target-scout` is a renamed GitHub fork of `j3ssie/osmedeus`; upstream kept as
  the `upstream` remote for deliberate merges; all engine work (our docs, .NET desk
  services, workflow packs, ledgers) lives in the same repo on top of upstream. This
  amends D1's "extend, not fork" wording: we own the source and may patch in-tree, but
  the discipline holds — minimal ledgered in-tree patches
  (`docs/upstream-patches.md`), pin the v5.x line, prefer documented extension points.
- D8: Trust domains and data boundary (derived from the hard requirements + D4 + D6;
  formulated in `architecture.md` §2/§10, operator pass pending): four domains T0 desk
  / T1 lane / T2 box / T3 exit with three invariants — tools run with dummy keys and
  the T1 proxy injects real ones per allowlisted host; untrusted tools never touch a
  database (results leave only as JSONL bundles + artifacts); untrusted tools never
  receive identities (identity broker injects per run, browser executor only). Engine
  DB holds operational state only. Structural law — changes only by a new
  decision-record entry.
- D9: v1 scope and placement (operator word 2026-12-17 "да, делай" — delegated
  defaults per the backlog proposal): v1 must-haves = box profile, policy gate,
  block classifier, dossier + felixCore emitter (RU pack + cost ledger second
  wave); box location = desk-only for v1 (podman boxes on the workstation;
  VPS lanes deferred to an open backlog ruling). Slice plan:
  `vertical-slice.md` (legs L1–L6, success criterion = custody-sealed evidence
  bundle traced to a box run through the slotctl ledger).

Next: architecture doc (components → Osmedeus constructs mapping, box network topology,
data flow to felixCore) → module contract spec → first vertical slice (one RU target,
preflight→probe→fingerprint→snapshot→delta→evidence) through writer→tests→review.

## 8. Post-hoc implications of the missing-subsystems scaffold (same day, after D1–D5)

The scaffold (research/missing-subsystems-scaffold.md) refines, not reverses, D1–D5:
- **D4 (box profile) gets its concrete mechanism**: `docker network --internal` (no NAT),
  per-run iptables chain + global nftables panic chain at priority −400 (must also cover
  the proxy's own egress bridge), mitmproxy dual profile (full-audit for tools with baked
  CA; metadata-only for the browser — decryption would rewrite its TLS fingerprint),
  remote DNS at the exit, leak canary fail-closed, trust domains where tools run with
  dummy API keys and the proxy injects real ones per allowlisted host.
- **New must-have: LLM gateway (U9)** — model routing + token budgets + prompt-injection
  gate. Crawled content is adversarial to the goldfish orchestrator; spotlighting /
  capability tagging / classifiers / human approval for destructive actions.
- **New decide-explicitly: nuclei OAST callbacks** — `oast.*` phone-home is third-party
  egress by default; self-host interactsh or run with `-ni`; note DNS callbacks bypass an
  HTTP proxy entirely.
- **Identity rule (U10)**: untrusted tools never receive identities; only the in-house
  browser executor holds credentials, injected per run by the broker (sops+age).
- **D3 (goldfish) unchanged**; the `agent`/`agent-acp` heavy tiers must sit behind the
  same LLM gateway budgets.
- **U3 (durable replay)**: Osmedeus has scheduling + run-state export but not Temporal-
  class deterministic replay — acceptable solo; revisit if runs become long/critical.
- **Module contract**: the scaffold's capability/risk manifest + fixed exit codes +
  proxy-activity heartbeats maps cleanly onto Osmedeus module YAML + our box runner —
  one spec to write, not two.

## 9. Addendum (2026-12-16, operator directives + local-stack review)

**Osmedeus links & reception:** repo `github.com/j3ssie/osmedeus`, docs
`docs.osmedeus.org` (llms.txt index). 6.7k stars / 1,045 forks / 135 watchers /
**12 contributors** / created 2018-11 / v5.1.4 2026-11-21 / 3 open issues. Recognized
niche-standard in the bug-bounty/recon community; single-maintainer bus factor;
premium edition (donation-gated workflows/tools) — core MIT. Verdict stands: adopt + pin
+ own extensions via its registries.

**.NET resolution (respects securityLabs ADR 0010 — .NET never on node/egress plane):**
Osmedeus extension points (custom runner/step executors) are Go in-process; instead of
writing Go we keep Osmedeus stock and use the **ADR 0011 two-choke-point seam pattern**:
- policy gate = **slotctl** (exists, .NET, desk) — called from workflows via
  bash/function steps over the existing 0700 unix-socket seam;
- **box broker** = new .NET desk daemon (modeled on egressd): provisions podman network +
  nftables chains + mitmproxy lane + leak canary before a module, tears down after
  (Osmedeus hooks pre/post + `runner_config.network/extra_args` reference the prepared
  lane); no Go on our side;
- dossier ingest + felixCore emitter + identity broker: .NET desk services.
Python tools stay inside boxes untouched; their JSONL bundles are consumed by the .NET
ingest (the "untrusted tools never touch DBs" principle maps 1:1).

**Podman:** Osmedeus shells the docker CLI → `podman-docker` shim. Spec-time checks:
rootless podman networks live in the user netns — kill-switch nftables rules must be
installed in the same netns (or run rootful podman inside the lab toolbench VM, where the
VM boundary is already the Tier-B isolation); netavark vs nftables backend interplay;
within the securityLabs stand the carrier is Incus (D14) — podman boxes run inside the
toolbench VM, consistent with ADR 0003/0006.

**Egress/box: ours vs market** (activity verified 2026-12-16):
- **Ours (adopt — no OSS equivalent exists):** slotctl admission (detection budget, freeze,
  leases, ledger) + egressd provider lifecycle + custody seals + footprint ledger +
  ephemeral-egress-stack doctrine L0–L5 (one-probe-one-attempt, no persistence, probe cost
  notes, per-lane fingerprints, freeze rule) + probe-ordering doctrine. The market has no
  "admission + detection-budget + custody" layer: HashiCorp **Boundary archived** (2026),
  OpenZiti is a different class (overlay networking), OpenBao covers secrets only. This is
  our differentiator — target-scout inherits it instead of reinventing U2/U4/U10.
- **Market (embed as commodity under our lanes):** mitmproxy 47.7k (chokepoint auditor),
  gost 8.1k MIT / sing-box 41k (lane transports; note sing-box licence NOASSERTION),
  proxychains-ng 10.7k GPL-2 / graftcp 2.6k (per-process forcing), microsocks 2.3k
  (local no-auth forwarder), 3proxy 5.7k; redsocks stale (2024-06). Sandbox runtimes
  (gVisor/microsandbox/E2B) stay optional tiers, not adopted wholesale.
- **Alignment finding → CONFIRMED (operator word 2026-12-16, recorded as D6):**
  securityLabs `lab-engine-overview.md` (ADRs 0003–0009) already sketches this engine —
  planner, toolVMs from SBOM images, lease-only egress, content recorded at the lab
  boundary, deterministic ingestion ("model reads structure, not raw bytes"), verification
  triad, blocks/configs/receipts, drop/defusing quarantine. Target-scout is positioned as
  the concrete instantiation of that deferred engine-architecture grilling, not a sibling
  invention (see D6 for the core image).
