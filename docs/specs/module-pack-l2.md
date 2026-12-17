# L2 — Module pack v0 + workflow generator (spec, 2026-12-17)

Vertical-slice leg L2. Produces (a) the first engine module — `httpx-probe` —
authored as a CONTRACT per module-contract §1, and (b) the generator that
renders the Osmedeus engine wiring (module-contract §2) from that contract.
Nothing here runs against a real target; images come with L3.

## Pack layout

```
modules/httpx-probe/
  contract.yaml      # module-contract §1 fields, machine-readable, THE source
  README.md          # ≤40 lines: what it does, what it may touch, exit codes
modules/README.md    # the pack index: one line per module (id, risk.mode, image)
tools/gen_module.py  # contract → osmedeus module YAML (python3, stdlib only)
```

## contract.yaml schema (= module-contract §1, verbatim field names)

`id, version, image (digest-pinned), capabilities{network, filesystem, exec,
browser, raw_sockets, identities}, risk{mode, invasive, destructive,
oob_callbacks}, resources{cpu, mem, pids, disk, wall, egress{reqs, bytes}},
contract{input{schema, mount}, output{findings, artifacts}, exit_codes,
heartbeat{kind, stall_after}}, probe{max_targets, wall, assert[]}`.

The generator VALIDATES this schema (unknown key / missing required / wrong
type = exit 2 with `contract: <path>: <reason>` line) and rejects
`risk.mode=active` without an explicit `authority: pending` marker (v0: httpx
probe is passive).

## Generated wiring (module-contract §2 shape, one YAML file)

`modules/<id>/generated.module.yaml` — committed (reviewable diff), but ALWAYS
regenerated: the generator writes it, the contract is the source; CI (post-v0)
re-generates and diffs. The generated file embeds:
- runner_config (image/network placeholder `lane-net-<run-id>`, env
  `TS_LANE/TS_RUN_ID/TS_BUDGET`, volumes `in:ro / out:rw` from contract mounts);
- hooks pre/post calling **function steps** `boxbroker.provision` /
  `boxbroker.teardown` (HOST-SIDE — function steps never enter the box;
  bash-stub hooks would run inside the untrusted image, r8-B1) over the 0700
  unix-socket seam to the .NET desk daemon — our Go stays zero (D7).
- `pre_condition` stub wired to a `slotctl_check` function step;
- the module's exit-code map consumed by decision routing (switch/case →
  goto/_end per upstream schema), block-signal stdout lines acknowledged by a
  classifier stub step.

## httpx-probe contract values (v0, passive)

Probe of one target's HTTP surface: `capabilities: egress-only, identities:
none, exec: false`; `risk: passive, non-invasive, non-destructive,
oob_callbacks: disabled`; resources `cpu 1, mem 512Mi, pids 128, disk 2Gi,
wall 15m, egress 2000 reqs / 50Mi`; exit codes per module-contract §1 table;
heartbeat proxy-activity 90s; probe asserts `http_200_ratio>0.5,
artifacts_nonempty`. Image: `registry.local/ts/httpx@sha256:PENDING-L3`
(the generator refuses to emit final wiring while the digest is the PENDING
marker — it emits with `# TODO(L3): pin digest` comment and exits 0; CI
post-v0 will fail on PENDING once L3 lands. This keeps L2 landable without
the image.)

## Validation requirements

1. `tools/gen_module.py modules/httpx-probe/contract.yaml` → generated file +
   exit 0 (with the PENDING comment).
2. Schema-violation probes (scratch contracts): unknown key, missing required,
   active-without-authority → exit 2 with the contract-path line.
3. The generated YAML passes upstream validation: `go build -o /tmp/osmedeus
   ./cmd` then `/tmp/osmedeus workflow validate <generated file>` (the binary
   is built in the test environment, not committed). The generator's python
   tests assert structure; ONE integration test builds osmedeus and validates
   (skip if `go` absent).
4. `gatekit yaml` on `modules/**` — no template-injection findings.

## Tests (python, stdlib+pytest, mirrors gatekit test style)

- good contract → generation succeeds, key structures present (hooks, env,
  volumes, decision routing map);
- each schema violation class → exit 2 + line shape;
- PENDING digest → TODO comment + exit 0;
- golden-file test: generated output matches the committed
  `generated.module.yaml` byte-for-byte (regeneration determinism);
- integration: osmedeus workflow validate (skippable, `@skipif no go`).

## Boundaries

modules/**, tools/gen_module.py, its tests under tests/gen_module/ — nothing
else. No real hosts in any fixture; the synthetic target for the slice is
`http://127.0.0.1:8099` (fixture site, L6) and may appear in examples.
