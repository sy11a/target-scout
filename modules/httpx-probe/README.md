# httpx-probe

Passive probe of one target's HTTP surface (v0). Sends plain HTTP requests to
the fixture/probe input list through the lane's mitmproxy egress (the only
network path), records status/code/fingerprint observations as `finding.v1`
JSONL records plus content-addressed artifacts.

## What it may touch
- Reads: `/job/in` (targets file, `targets.v1.json`, read-only mount).
- Writes: `/job/out` only — `findings.jsonl`, `artifacts/`, `manifest.json`.
- Network: egress-only via `TS_LANE`; no ingress listeners, no identities,
  no exec, no browser, no raw sockets. `oob_callbacks` disabled.
- Budget per run: 2000 requests / 50Mi egress, 1 cpu / 512Mi mem / 128 pids,
  2Gi disk, 15m wall; heartbeat `proxy-activity`, stalled after 90s.

## Exit codes (fixed table — modules may not invent codes)
| code | meaning      | routing (contract.md §1)                    |
|------|--------------|---------------------------------------------|
| 0    | ok           | continue                                    |
| 2    | bad_input    | fail the visit, record, continue the flow   |
| 3    | transient    | retry with backoff (max 2)                  |
| 4    | auth_required| identity broker queue                       |
| 5    | blocked      | park + classifier / decision routing        |
| 6    | budget       | park + classifier / decision routing        |
| 7    | crash        | fail the visit, record, continue the flow   |
| 8    | timeout      | fail the visit, record, continue the flow   |

Block signals (stdout lines `signal: block class=<class> confidence=<0..1>
evidence=<ref>`) are consumed by the classifier step BEFORE exit-code routing:
signals refine routing, codes decide it.

Probe (canary) runs first on synthetic fixtures baked into the image —
max 5 fixture targets, 120s wall, asserts `http_200_ratio>0.5`,
`artifacts_nonempty`; probe failure exits 3.

Engine wiring is GENERATED — never hand-edit `generated.module.yaml`;
edit `contract.yaml` and run `python3 tools/gen_module.py <contract path>`.
