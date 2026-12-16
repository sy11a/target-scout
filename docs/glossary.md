# Glossary — sy11a_targetScout

Check here before inventing a term; add terms as they emerge (one line each).
Sources: `docs/specs/brief.md`, `docs/specs/base-evaluation.md`, `docs/research/*`.

- **Box** — one ephemeral container run (one run = one box, no state carried between
  runs). The engine's isolation unit (hard requirement 2).
- **Box broker** — the planned .NET desk daemon (modeled on egressd) that provisions a
  podman network + nftables chains + mitmproxy lane + leak canary before a module and
  tears them down after; Osmedeus hooks (pre/post) call it (D6/§9).
- **Chokepoint** — the single egress inspection point of a lane: mitmproxy (full-audit
  or metadata-only profile).
- **Dossier (store)** — the per-target knowledge store (SQLite WAL + content-addressed
  blobs) fed by host-side ingest of box JSONL bundles; system of record for target
  facts, outside this repo.
- **Detection budget** — slotctl's per-target limit on how much observable scanning a
  target may see in a window; inherited lab-engine law (ADR 0003–0009).
- **Egressd** — the execution choke point of the egress lifecycle service (provider
  adapters, L5 lifecycle, journal, reconcile); sibling of slotctl under the ADR 0011
  two-choke-point topology, implemented in the `sy11a_egressctl` umbrella repo
  (`docs/specs/egress-lifecycle-tool.md`). The **box broker** (this repo) is a new
  sibling daemon of the same pattern for box lanes — an additional consumer of the
  same seam, not a modification of egressctl.
- **felixCore emitter** — the .NET desk service that turns verified dossier facts into
  felixCore evidence bundles (claims + evidence). The engine's only sink for facts.
- **Goldfish** — the operating point: LLM compiles a typed plan (`llm` step,
  json-schema), deterministic executors run it, zero tokens in the executor (D5).
  `agent`/`agent-acp` steps = heavy mode, gateway-gated.
- **Kill-switch** — host nftables rules that cut a box off the network on leak
  detection; must live in the same netns as a rootless podman network (§9 check).
- **Lane** — one isolated egress path (proxy transport + identity + fingerprint) a box
  is bound to; single egress point per box (hard requirement 3).
- **Leak canary** — entrypoint canary that fails the box closed if any non-proxy
  egress is observed (part of the box profile, D4).
- **Policy gate** — pre-run step calling slotctl (scope check, lane allow-list, rate
  caps, RoE/legal checklist); refuses to run without a policy match (gap 2).
- **RU module pack** — our modules for RU-hosting fingerprints (DDoS-Guard/StormWall/
  Qrator), Bitrix/OpenCart/Tilda patterns, counter pivots (gap 6).
- **slotctl** — the existing .NET admission service (detection budget, freeze, leases,
  ledger); the policy gate behind the unix-socket seam (ADR 0011 pattern).
- **Tier A/B/C (isolation tiers)** — A: rootless podman + internal net + nftables +
  mitmproxy + caps (default); B: disposable KVM/libkrun VM for raw-socket/Chrome needs;
  C: LLM-agent shell commands under bwrap/nsjail through the same proxy.
- **Toolbench VM** — the securityLabs VM that carries podman boxes inside the Incus
  stand (D14); the VM boundary provides Tier B isolation.
- **Verification triad** — inherited lab-engine law: a finding stands only with its
  three-legged verification (reproduce, alternate channel, artifact).
