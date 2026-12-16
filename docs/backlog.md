# Backlog — sy11a_targetScout

Queue of specs and work items. Decision record: `docs/specs/base-evaluation.md` §7.

## Open

- [ ] **operator pass on architecture v0** (`docs/specs/architecture.md`) — then it
      becomes the working authority for the two specs below
- [x] **architecture doc** — landed as v0 (2026-12-16): system shape, trust domains,
      box lifecycle, network topology, component→construct mapping, control loop,
      data flow, process inventory; D8 formulated
- [ ] **module contract spec** — capability/risk manifest + fixed exit codes +
      proxy-activity heartbeats on Osmedeus module YAML + box runner (one spec, §8)
- [ ] **vertical slice 1** — one synthetic target: preflight→probe→fingerprint→
      snapshot→delta→evidence, through writer→tests→review (after the two specs)
- [ ] v1 scope ruling — which of the 8 components are must-have first (proposal in
      base-evaluation §5 gaps list) — operator
- [ ] box location — desk-only vs which VPS hosts lanes (proxyctl lane placement) — operator
- [ ] felixCore emitter contract shape (claim types, evidence bundle format) — with felixCore repo
- [ ] podman spec-time checks (§9): rootless netns nftables placement, netavark↔nftables,
      rootful-in-toolbench alternative
- [ ] nuclei OAST decision — self-host interactsh vs `-ni` (DNS callbacks bypass HTTP proxy)
- [ ] LLM gateway spec (U9) — model routing, token budgets, prompt-injection gate; heavy
      tiers must sit behind it
- [ ] sing-box licence check (NOASSERTION) before adoption as lane transport
- [ ] Go toolchain on the desk — writer/test gates need `go`; not installed
      (2026-12-16). Install method = operator call (dnf / toolbox / toolbench-only)

## Merge-notes (upstream)

- 2026-12-16 fork bootstrap at v5.1.4 (upstream main). No upstream merges yet.
