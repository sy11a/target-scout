# Backlog — sy11a_targetScout

Queue of specs and work items. Decision record: `docs/specs/base-evaluation.md` §7.

## Open

- [ ] **module contract spec** — next (architecture §3/§5 + missing-subsystems
      scaffold §4); the quality-gate train (sy11a_gatekit) was inserted before it
      by operator word and is now DONE
- [ ] **vertical slice 1** — one synthetic target: preflight→probe→fingerprint→
      snapshot→delta→evidence, through writer→tests→review (after the module
      contract spec)
- [x] operator pass on architecture v0 — DONE 2026-12-16 evening ("ок, все ок");
      architecture is the working authority now
- [x] Go toolchain on the desk — SYSTEM-wide golang 1.27.5 via dnf (2026-12-16
      evening, operator-installed; ~/.local/bin symlinks removed; the old
      user-space SDK dir ~/.local/share/go-sdk left in place, harmless, operator
      may delete). Both gates green on the full upstream tree.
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

## Quality gates (wired)

- sy11a_gatekit r2 (fb66309117c8af7efb7d7872b1b6ddfb518559e8 = fb66309-line) pinned; CI `gates` workflow green (seam vs pin +
  all gates since pin); writer profile gate chain = go build/vet + gatekit all
  --base origin/main; ledger rows for the three sanctioned bootstrap deviations
  (AGENTS.md 100 / CLAUDE.md 750 / .gitignore 20); gate-set ruling lives in
  sy11a/target-scout issue #1 (decision:do).

## Merge-notes (upstream)

- 2026-12-16 fork bootstrap at v5.1.4 (upstream main). No upstream merges yet.

## Merge-notes (upstream)

- 2026-12-16 fork bootstrap at v5.1.4 (upstream main). No upstream merges yet.
