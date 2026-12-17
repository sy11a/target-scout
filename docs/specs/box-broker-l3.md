# L3 — Box broker minimal (spec, 2026-12-17)

Vertical-slice leg L3: the desk-side provisioner/teardown of ONE lane shape.
Environment verified live on the desk (2026-12-17): podman 6.2.1 rootless,
nftables 1.1.6, mitmproxy/mitmdump installed. CLI-first (the ADR-0011 daemon
upgrade is a later decision); the module-contract §2 hooks call this CLI.

## Product

.NET 11 console tool in this repo (sibling of TsDossier):

```
src/TsBoxBroker/TsBoxBroker.csproj
tests/TsBoxBroker.Tests/
```

CLI (exit codes 0/1/2; fail closed everywhere):

```
ts-boxbroker provision --contract <module contract.yaml> --run-id <id> --jobdir <dir>
    → stdout: the runner_config fragment (YAML) referencing the prepared lane
ts-boxbroker teardown  --run-id <id>
ts-boxbroker status    --run-id <id>
ts-boxbroker gc                                  # list orphaned lanes
```

## Provision sequence (per run-id; names deterministic: `tsb-<run-id>-*`)

1. **slotctl seam stub**: v1 = a config check (policy file present, module id
   allow-listed) — the REAL slotctl client is L4; the seam call site is
   already shaped for it (0700 unix socket path in config).
2. **Podman network**: `podman network create --internal --subnet <unique
   10.66.<r>.0/24> tsb-<id>-net` (internal = no NAT, no default route).
3. **nftables**: per-run chain in the rootless netns hosting podman networks
   (spec-time check §9 resolved empirically: verify the netns in tests and
   place rules where podman's own rules live — `nft list ruleset` before/after
   in tests), + the GLOBAL panic chain `tsb-panic` at priority −400
   (create-if-missing; arming is an explicit `ts-boxbroker panic --arm |
   --disarm`, never automatic).
4. **mitmproxy lane**: mitmdump container on both the run network and the
   egress bridge; profile per contract: full-audit (tools with baked CA) or
   metadata-only (browser). v1 ships the full-audit shape; metadata-only is a
   config flag without a browser module to test it.
5. **Leak canary**: a small container on the run net whose only job is: try
   direct egress (non-proxy) → MUST fail; try egress via the lane → MUST
   succeed to the desk-local verifier (not the internet). Canary failure to
   fail-direct = kill-switch arm + provision FAILS (fail closed).
6. **Emit** `runner_config` fragment: network name, env
   (`TS_LANE=http://<mitm-ip>:8080`, `TS_RUN_ID`, `TS_BUDGET=reqs,bytes` from
   contract resources.egress), extra_args (caps drop, read-only rootfs,
   pids/mem/cpu caps — from contract.resources), volumes from the contract
   mounts.
7. **Budget enforcement** at the lane: mitmdump with a token-bucket addon
   (our script, shipped under `tools/`): reqs/bytes counters per run-id; over
   budget = connection reset (the box sees network failure → exits 6 per its
   contract).

## Teardown

Remove canary + mitmproxy containers → run network → per-run nftables chain.
Verify: `podman ps -a` and `nft list ruleset` contain no `tsb-<id>` remnants;
report anything left. `gc`: list run-id remnants older than a threshold.

## Testing (three tiers, all synthetic)

- **Unit (no podman)**: fragment generation from a contract; name
  determinism; budget arithmetic; config parsing. Contract fixtures synthetic.
- **Integration (podman, skippable `@skipif no podman`)**: full provision →
  canary green → teardown → gc clean; leak canary actually blocked (direct
  egress fails); kill-switch arm cuts an established flow.
- **Never**: any real target, any external egress (the verifier is a desk-
  local http server fixture).

## Boundaries

D8 laws hold: the broker NEVER puts credentials in boxes; the lane is the
only egress; broker state carries no target facts (run-id + contract id only).
Incus/toolbench VM (Tier B) is out of v1 scope — Tier A only.
