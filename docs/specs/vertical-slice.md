# Vertical slice 1 — plan and scope (v0, 2026-12-17)

Status: **decided** (operator word 2026-12-17 "да, делай" — defaults adopted from
the backlog proposal; recorded as D9 in base-evaluation §7). This plan sequences
the legs; each leg lands through writer→tests→review with its own spec section.

## D9 — v1 scope and placement (operator-delegated, 2026-12-17)

- **v1 must-haves** (first deployment): box profile (U1), policy gate (U2),
  block classifier (gap 3), dossier + felixCore emitter (gap 4). Second wave:
  RU module pack, cost ledger. Deferred: everything else in the U/S/D map.
- **Box location**: desk-only for v1 — podman boxes on the workstation through
  desk-provisioned lanes; VPS lanes and remote runners come when a sweep needs
  them (backlog stays open for that ruling).

## The slice (one synthetic target, end to end)

`preflight → probe → fingerprint → snapshot → delta → evidence` for ONE target
served by a synthetic local fixture site (localhost fixtures — nothing real,
nothing external; the egress lane exists and is exercised, but the target is a
container on the desk). Success criterion: a felixCore evidence bundle exists
whose claims trace back to custody-sealed blobs produced inside a box, with the
slotctl ledger showing the run.

## Legs (in order, each independently landable)

1. **L1 dossier ingest v0 (.NET)** — THIS LEG. Bundle reader: manifest +
   findings.v1 validation (reject unknown types/fields per schema), trusted-side
   re-validation (lengths, control chars, URL/IDNA normalization), content-
   addressed blob store with custody sealing (sha256), dossier SQLite (WAL,
   schema per structure-fingerprint scaffold draft §Target-dossier data model,
   trimmed to v1 tables: target/visit/page_snapshot/tech_observation/
   detector_run/evidence_link). Synthetic fixtures in tests. No boxes needed.
2. **L2 module pack v0 + workflow generator** — the httpx-probe module
   (module.yaml per the module contract) + the generator that renders engine
   wiring from a contract (architecture §5 "generated FROM the contract").
   Validated by `osmedeus workflow validate` + `gatekit yaml`.
3. **L3 box broker minimal (.NET)** — provision/teardown for ONE lane shape:
   podman internal network + nftables chain + mitmproxy container + leak canary
   + `runner_config` fragment on stdout. Verified by integration tests with a
   synthetic canary box (no real target).
4. **L4 policy gate seam** — slotctl unix-socket client (admission call,
   refusal mapping to exit 6, audit trail). Needs slotctl present on the desk
   (securityLabs stand) — availability check is L4's first task; if absent, the
   leg lands with a stub seam and a flagged integration test.
5. **L5 emitter** — verified dossier facts → felixCore evidence bundles
   (contract with the felixCore repo — that joint spec is L5's first task;
   felixCore is live, so the contract gets negotiated against its real
   evidence format, not invented).
6. **L6 end-to-end slice** — assemble L1–L5 behind one flow, run the synthetic
   site, produce the evidence bundle, and prove the success criterion.

## What this slice deliberately does NOT include

Browser engine (C1) — second wave after the HTTP-first path proves the
plumbing; captcha pipeline; multi-lane; VPS. Each comes as its own slice.
