# httpx-probe

Passive probe of one target's HTTP surface (v0). Sends plain HTTP requests to
the fixture/probe input list through the lane's mitmproxy egress (the only
network path), records status/code/fingerprint observations as `finding.v1`
JSONL records plus content-addressed artifacts.

## What it may touch
- Reads: `/job/in` (targets file, `targets.v1.json`, read-only mount).
- Writes: `/job/out` only — `findings.jsonl`, `artifacts/`. The broker-owned
  verdict dir (`/job/verdict`) is NEVER mounted into the box.
- Network: egress-only via `TS_LANE`; no ingress, no identities, no exec,
  no browser, no raw sockets; `oob_callbacks` disabled.
- Budget per run: 2000 requests / 50Mi egress, 1 cpu / 512Mi mem / 128 pids,
  2Gi disk, 15m wall; heartbeat `proxy-activity`, stalled after 90s.

## Exit codes (fixed table — modules may not invent codes)
| code | meaning      | routing (contract.md §1)                    |
|------|--------------|---------------------------------------------|
| 0    | ok           | continue                                    |
| 2    | bad_input    | fail the visit, record, continue the flow   |
| 3    | transient    | one bounded retry (unrolled step 2, no backoff); then park |
| 4    | auth_required| identity broker queue                       |
| 5    | blocked      | park + classifier / decision routing        |
| 6    | budget       | park + classifier / decision routing        |
| 7    | crash        | fail the visit, record, continue the flow   |
| 8    | timeout      | fail the visit, record, continue the flow   |

Block signals (`signal: block class=<class> ...`) are consumed BEFORE
exit-code routing: signals refine routing, codes decide it. The in-box
classifier only prints matching lines; the orchestrator seals that stdout
into the broker-owned verdict dir and a HOST-side step normalizes the class
against the fixed taxonomy (anything outside it becomes `unknown`).
Probe (canary) runs first on baked-in synthetic fixtures; failure exits 3.

Engine wiring is GENERATED — never hand-edit `generated.module.yaml`;
edit `contract.yaml` and run `python3 tools/gen_module.py <contract path>`.
Per the runtime-filling law (module-contract §2): no top-level `runner_config`;
hooks are host-side `type: function` steps; the jobdir travels only as the
broker-set `ts_jobdir`/`TS_JOBDIR` value, never as a shell template.
