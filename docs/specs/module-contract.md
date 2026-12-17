# Module contract — target-scout engine modules (v0, 2026-12-17)

Status: **draft v0** for the operator's pass. Derives from `architecture.md`
(working authority), `base-evaluation.md` D1–D8, and the missing-subsystems
scaffold §4 (its draft YAML, hardened here). Grounded in the real Osmedeus v5
module schema (`platform/osmedeus-dashboard/mock-workflows/`, read live:
`runner_config.image / env / volumes / persistent / network / extra_args`,
`step_runner_config` per-step override, steps with `type/command/commands/
parallel_commands`, `pre_condition`, `hooks.pre_scan_steps/post_scan_steps`).

One contract, not two: what a module IS for the operator (capability/risk) and
what it IS for the engine (YAML + box wiring) is the same document.

## 1. The contract fields (module.yaml front section)

Every engine module declares:

```yaml
id: httpx-probe                      # engine-unique, kebab-case
version: 1                           # contract revision; bump on behavior change
image: registry.local/ts/httpx@sha256:<digest>   # digest-pinned, never :tag
capabilities:
  network: egress-only               # egress-only | none (never ingress listeners)
  filesystem: [r:/job/in, w:/job/out]  # mount-scoped, nothing else
  exec: false                        # may the box spawn further processes
  browser: false
  raw_sockets: false
  identities: none                   # none | injected (identity broker only)
risk:
  mode: passive | active             # active tiers sealed until slotctl authority
  invasive: false                    # touches the target beyond observation
  destructive: false                 # true ⇒ per-run human approval (slotctl)
  oob_callbacks: disabled            # nuclei-class phone-home; see OAST backlog
resources:
  cpu: 1 ; mem: 512Mi ; pids: 128 ; disk: 2Gi ; wall: 30m
  egress: { reqs: 5000, bytes: 200Mi }   # enforced at the T1 proxy, per run
contract:
  input:  { schema: targets.v1.json, mount: /job/in:ro }
  output: { findings: /job/out/findings.jsonl#finding.v1,
            artifacts: /job/out/artifacts/ }
  exit_codes: { 0: ok, 2: bad_input, 3: transient, 4: auth_required,
                5: blocked, 6: budget, 7: crash, 8: timeout }
  heartbeat: { kind: proxy-activity, stall_after: 120s }
probe: { max_targets: 5, wall: 120s,
         assert: [http_200_ratio>0.5, artifacts_nonempty] }
```

Rules that make the manifest binding (not documentation):
- **slotctl reads it.** The policy gate refuses runs whose `risk.mode=active`
  lacks a valid authority lease, whose `resources.egress` exceeds the target's
  detection budget, or whose `capabilities.identities=injected` without a broker
  identity record.
- **The box broker enforces `capabilities` structurally** (network=none boxes get
  no lane at all; filesystem mounts are built from `contract` mounts; exec=false
  boxes get `--security-opt no-new-processes`-class hardening where the runtime
  supports it).
- **The T1 proxy enforces `resources.egress`** (token bucket per run) and
  injects real API keys only for hosts in the module's allowlist.
- **The orchestrator treats exit codes as the routing table**: 0 → continue;
  3 (transient) → exactly ONE bounded retry (deterministic unrolled step; the
  upstream executor has no goto loop guard, and broker-side backoff comes with
  L3 pacing); then park. 5/6 → park + classifier/decision routing;
  4 → identity broker queue; 2/7/8 → fail the visit, record, continue the flow.
- The **block classifier** consumes the module's structured block signals
  (stdout lines `signal: block class=<class> confidence=<0..1> evidence=<ref>`)
  before any exit-code routing — signals refine routing, codes decide it.

## 2. Mapping to Osmedeus constructs (what the engine runs)

**Runtime-filling law (from review r8; upstream fills `{{…}}` templates ONLY
in `step_runner_config`, never in a module's top-level `runner_config` —
dispatcher.go:355 / runner.go:149):**
- Every templated value (network, env, volumes) goes into the run step's
  `step_runner_config`; the top-level `runner_config` stays literal or absent.
- **Hooks are `type: function` steps and run HOST-SIDE** — never bash inside
  the untrusted image (provisioning before the lane exists would run inside
  the box). bash stubs are forbidden for hooks.
- **Cross-boundary values travel via broker-set env, not templates**: the
  broker provisions the jobdir and passes `TS_JOBDIR` (its own absolute path)
  in the provisioned env — target-derived `{{Output}}` names never enter
  shell source (`sanitizeTargetSpace` leaves `$()` and backticks alive).
- **Verdict/exports cross the boundary on a broker-owned mount** the module
  never gets write access to (`/job/verdict`, provisioned by the broker,
  writable only host-side): a box cannot plant a symlink there that the
  host-side export read would follow.

```yaml
# engine wiring generated FROM the contract — never hand-written per module
- name: <id>
  type: bash
  command: /opt/ts/run-module <id>                 # fixed entrypoint in the image
  pre_condition: '"{{slotctl_status}}" == "ok"'  # var set by a function step; the
  # template value MUST be quoted inside the JS comparison (unquoted renders a
  # ReferenceError at runtime — upstream eval treats the step as FAILED)
  timeout: <resources.wall>
  step_runner_config:                              # templates live HERE (they fill)
    image: <contract.image>
    network: <lane-net-<run-id>>                   # provisioned by the box broker
    extra_args: <broker-issued flags>              # caps, netns, canary env
    env:
      TS_LANE: <mitmproxy-lane-url>                # the ONLY egress
      TS_RUN_ID: <run-id>
      TS_JOBDIR: <broker-set absolute path>        # broker-known, not a template
      TS_BUDGET: <reqs,bytes>                      # proxy-side token bucket
    volumes:
      - <jobdir>/in:/job/in:ro
      - <jobdir>/out:/job/out:rw                   # module-writable output
      - <jobdir>/verdict:/job/verdict              # broker-owned; module: NO mount
  hooks:
    pre_scan_steps:  [ { type: function, function: boxbroker.provision } ]
    post_scan_steps: [ { type: function, function: boxbroker.teardown } ]
```

- `boxbroker.provision` / `boxbroker.teardown` are bash/function steps calling the
  .NET desk daemon over the 0700 unix-socket seam (ADR 0011 pattern) — our Go
  stays zero (D7).
- The broker provisions per the contract BEFORE the first step and tears down
  after post_scan; run-scoped podman network + nftables chain + mitmproxy lane +
  leak canary (architecture §3).

## 3. The JSONL bundle contract (the box's only output channel)

One bundle per run at `/job/out/`:
- `manifest.json` — `{module, module_version, image_digest, run_id, started_utc,
  finished_utc, exit_code, tool_versions, config_hash, lane_fingerprint,
  counts{records,artifacts}, sha256:{findings.jsonl, artifacts/*}}`
- `findings.jsonl` — append-only records, one JSON object per line:
  `{type, subject, observed_at, value, locator, confidence, evidence{blob_sha,
  media_type, bytes}, source_tool, source_version}` — no free prose fields;
  unknown `type` values are ingest-rejected (schema versioned `finding.v1`).
- `artifacts/` — blobs referenced by `evidence.blob_sha` (content-addressed on
  ingest; the ingest copies into the dossier blob store and seals custody).

Ingest-side law (D8): the ingest is the single dossier writer; it validates
every record against `finding.v1`, re-validates on the trusted side, normalizes
(URL/IDNA/charset, boilerplate), and never trusts box-side counts — counts are
recomputed. A box that lies produces a sealed, attributable lie.

## 4. Probe (canary) contract

Before steady state, every module runs its `probe` on synthetic fixtures
baked into the image (never on the target): `max_targets` fixture inputs,
`wall` budget, asserts. Probe failure = `exit 3` (transient) → environment
probe path (exit-IP geo, DNS leak, clock skew) → block-classifier verdict.
The five-stage ramp of architecture §6 consumes this.

## 5. What this spec does NOT decide

The dossier schema (separate spec, after the emitter contract with felixCore),
the identity broker's vault shape (sops+age details), RU module pack contents
(backlog), and the nuclei OAST route (backlog decision). Module-specific
contracts (katana, httpx, nuclei, browser-executor) instantiate this spec —
each lands as its own short document with the SAME section skeleton as §1.

## 6. Agent-navigability rules (operator directive, 2026-12-17)

- Every module lives at `modules/<id>/contract.yaml` + `modules/<id>/README.md`
  (≤40 lines: what it does, what it may touch, its exit codes) — an agent reads
  README first, contract second, never has to reverse-engineer behavior. The
  generated wiring lands beside them as `generated.module.yaml` (regenerated,
  never hand-edited; the golden test proves regeneration determinism).
- Contract fields are machine-checked: `gatekit` grows a `contract` check
  (post-v0 item) validating §1 structure on every diff to `modules/**` — the
  uniformity rule the CI can hold.
- No module invents its own exit codes, signal line formats, or bundle shapes —
  deviations are spec changes (decision record), not local choices.
