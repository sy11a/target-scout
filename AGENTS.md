# sy11a_targetScout — Project Instructions

Target-scouting engine: reconnaissance ahead of an assessment — crawls web targets,
maps their structure, fingerprints technology, handles blocks, keeps per-target delta
history, and emits verified evidence into felixCore. This repo is a **fork-as-base**
of Osmedeus v5 (D7): `j3ssie/osmedeus` is the parent, our engine work lives on top of
it in this repository. Positioning (D6): target-scout is the concrete instantiation of
the securityLabs lab engine (`lab-engine-overview.md`, ADR 0003–0009); those laws are
inherited, not reinvented.

**Precedence:** this file > `docs/specs/` > `CLAUDE-upstream.md` (the upstream agent
guide to the engine internals — build, test, architecture; read it before touching Go
code) > upstream README.

## Law

- **Leak wall (critical here):** no engagement names, hosts, IPs, credentials, or store
  contents in any tracked artifact — this repo builds a tool whose subject is real
  targets; the targets themselves never enter it. The engine DB holds operational state
  only; target knowledge lives in the dossier store and felixCore stores outside this
  repo. Target-masking law applies
  (`~/Knowledge/homelab-sec/Reference/Target Name Masking.md`).
- **Language:** English in every tracked artifact.
- **Decision gate** (operator rule 2026-11-16, automatic triage 2026-11-20, every
  `~/Repository_v2` repo): findings outside the approved task are filed as GitHub issues
  here with `needs-decision` and are not worked on until triaged. Reserved for the
  operator: new gate rules, gate loosening, trust widening. Full text:
  sy11a_analyzers sy11a/sy11a_analyzers#1331.

## Fork discipline (D7)

- Remotes: `origin` = sy11a/target-scout (this fork), `upstream` = j3ssie/osmedeus.
- The base rides the pinned v5.x line; never track upstream main blindly — merge
  deliberately (`git fetch upstream && git merge upstream/main`) and record what the
  merge brought into the merge-notes section of `docs/backlog.md`. The pin lives in
  `docs/upstream-pin` (upstream commit `6c9f6fd` at bootstrap, v5.1.4+5) and is
  enforced by the seam gate (`gatekit seam`, sy11a_gatekit).
- **Upstream files are sacred by default** (minimal diff = cheap merges). The two
  sanctioned exceptions, both from fork bootstrap 2026-12-16: (1) root `AGENTS.md` —
  upstream's symlink was replaced by this constitution, upstream's guide preserved
  verbatim at `CLAUDE-upstream.md`, `CLAUDE.md` now symlinks to `AGENTS.md`;
  (2) `.gitignore` — sy11a additions appended in a marked block at the end.
- Every in-tree patch to upstream Go code is ledgered in `docs/upstream-patches.md`
  (file, reason, upstream-PR candidate). Prefer new files and documented extension
  points (custom runners, step executors, functions, CLI commands) over editing
  upstream files. Our Go code is currently **zero** by design (D7 keeps it that way
  until a ledger entry says otherwise).

## Wiring

- Topic brief (what the engine IS, hard requirements, the 8 components):
  `docs/specs/brief.md`
- Architecture (how the engine is built — the working authority once passed):
  `docs/specs/architecture.md`
- Decision record D1–D8: `docs/specs/base-evaluation.md` §7 — new decisions append
  there; `docs/adr/` opens when a spec-level decision needs its own file
- Market/landscape evidence: `docs/specs/market-landscape.md` (unverified leads: its §7)
- Research scaffolds: `docs/research/`
- Glossary: `docs/glossary.md` — check before inventing a term; add terms as they emerge
- Queue: `docs/backlog.md`
- Session handoff: `docs/handoff/next-session.md` (gitignored)
- Upstream-patch ledger: `docs/upstream-patches.md`
- Code work: delegated writer→tests→review loop via lean-worker
  (`.lean-worker/profiles.json`); the orchestrating session does not write production
  code; tests by a separate worker; review precedes merge
- Resources discovered while researching go to `sy11a_seclib` (standing deposit rule)
- Ops separation (2026-12-08): practical engagement work lives in a dedicated ops
  workspace outside all platform repos (operator-held pointer, own constitution);
  engagement facts never cross the wall in either direction. This repo NEVER holds
  engagement data.
