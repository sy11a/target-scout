# Target-Scout Engine — brief (baseline, 2026-12-16)

An engine that scouts web targets prior to technical assessment: crawls sites, maps their
structure, fingerprints their technology, handles blocks, keeps per-target history with
delta updates, and feeds an evidence-based knowledge platform (felixCore).

Status: **base decided** (2026-12-16, operator + evaluation): extend Osmedeus v5
community core; karton not adopted (reference only). Captcha policy: simple → solve,
hard → report. Runtime: container boxes + sealed lane network + mitmproxy chokepoint.
Autonomy: goldfish (llm json-schema plans + YAML reflexes; agent/acp as heavy mode).
Positioning (D6, operator 2026-12-16): **concrete instantiation of the securityLabs lab
engine** (ADRs 0003–0009 inherited, not reinvented). See `base-evaluation.md`
(decision record D1–D8) and `market-landscape.md`. Remaining
unverified leads: §7 of market-landscape. Next: architecture doc → vertical slice.

## Hard requirements (operator, fixed — not open for debate)

1. **Untrusted-by-default:** every third-party/open-source tool included in the engine is
   considered unsafe by default. No exceptions for reputation.
2. **Short-lived box:** the engine runs every tool/run in an ephemeral container
   (one run = one box, no state carried between runs).
3. **Single egress point:** each box's only network opening is our proxy port — all egress
   goes through our proxy lane; nothing reaches the internet directly.

## Operator's 8 components (the sketch, 2026-12-16)

1. **Browser engine** — a working browser-automation core (Playwright-class). Adaptive:
   recognizes what error/block it hit and acts situationally (some autonomy); OR goldfish-style:
   emits crisp structured signals to the orchestrating LLM (the uicheck pattern: orchestrator
   compiles a plan, executor runs it deterministically, zero tokens in the executor), which
   decides next actions per situation. Research engine variants; possibly reuse uicheck.
2. **Orchestrator (anti-block brain)** — smart run management: bypass automatic-visit blocks
   (captchas, request-timing bans). Accelerate where safe; human-like behavior where risky.
   Research the state of the art in this space.
3. **Fail-fast on long operations** — periodic mid-run validation that the right information
   is being collected and the run is on plan — not discovering failure two hours in.
4. **Site-structure crawler** — on entering a site, obtains its site-map (which pages are
   indexed), recognizes auto-generated page patterns and how to interact with them; produces
   the complex picture the orchestrator consumes. May be a separate automatic pre-check that
   prepares information for agent verification.
5. **Technology decomposer** — pattern + direct-evidence analysis of the target's stack:
   libraries, versions — the material vulnerability search needs.
6. **Captcha solver** — bypasses protections when we hit them, or escalates to the operator
   to mint tokens with their help. Operations must be asynchronous; the main flow never blocks.
7. **Delta storage** — a growing store of everything we know per target: full interaction
   history, behavioral specifics, technologies over time. On revisit we take the delta and
   update — never re-collect from scratch.
8. **Integration with the operations system** — felixCore (typed, temporal, evidence-linked
   claim graph per engagement). This engine becomes its first full-fledged producing module;
   integration shape must be understood early.

## In-house assets to reuse (candidates, to be confirmed by research)

- `uicheck` (sy11a_uicheck): .NET/Playwright, goldfish pattern — plan→execute→verdict,
  ask-queue, parked tests. Core layer is site-agnostic.
- `felixCore` (sy11a_felixCore): claim graph per engagement; engine output = its evidence
  stream. No engagement facts in code repos — stores live outside.
- Proxy posture: `proxyctl`/torfly (tor SOCKS) + chisel lanes (non-tor), per-site transport
  map already proven in the lead-pool work; `egressctl`, `agenttrace`, lean-worker fleet.
- Lead-pool crawler adapters (`security-services-market/leads/tools`) — v0 skeleton, package
  don't rewrite if reusable.

## Open questions (to grill the operator after research returns)

- ~~Base vs build~~ → DECIDED: extend Osmedeus v5, karton reference-only (base-evaluation.md D1/D2).
- ~~Runtime choice~~ → container boxes + sealed lane network + mitmproxy chokepoint (D4).
- ~~Model strategy / operating point~~ → goldfish default (D5).
- v1 scope: which of the 8 components are must-have at first deployment (proposal in
  base-evaluation.md §5 gaps list — box profile, policy gate, classifier, dossier+emitter
  first; RU pack, cost ledger second).
- Box location: desk-only vs which VPS hosts lanes (ties into proxyctl lane placement).
- felixCore emitter contract shape (claim types, evidence bundle format) — with felixCore repo.
