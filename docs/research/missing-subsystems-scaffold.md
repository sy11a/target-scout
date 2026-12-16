# Scaffold: missing subsystems (research agent, 2026-12-16)

Source: research subagent blocked by lean-worker-guard (no live fetches — 5th of 5).
Model recall, unverified; section 6 = verification checklist ordered by design impact.
Parent-session cross-checks noted at the end.

## 1. Full component map (the 8 → complete system)

Ranking: **Must / Should / Defer** at solo scale.

| # | Subsystem | In the 8? | Rank |
|---|---|---|---|
| U1 | Untrusted-tool runner: sandbox, single-egress proxy, resource limits, image pinning | hard req, no component | **Must** |
| U2 | Scope/policy/legal gate (allow-deny, rate caps, RoE, active-scan unlock) | no | **Must** |
| U3 | Durable orchestration: checkpoint/resume, calendars | partly (C3 fail-fast only) | **Must** |
| U4 | Kill switch, circuit breakers, dead-man's switch | no | **Must** |
| U5 | Evidence capture with integrity (screenshot/HAR/WARC/SingleFile + hashes) | no (C7 stores deltas, not evidence) | **Must** |
| U6 | Run tracing + structured logs (OTel, replay) | no | **Must** |
| U7 | Alert/digest/approval channel | partly (C6 escalation only) | **Must** |
| U8 | Normalization (URL, IDNA, charset, boilerplate, language, content hash) | no, C7 depends on it | **Must** |
| U9 | LLM gateway: model routing, token budgets, **prompt-injection gate** | no | **Must** |
| U10 | Session/identity vault (cookies, storage_state hygiene) | no | Must if logins in scope |
| U11 | Passive-first pre-flight intel (CT, passive DNS, RDAP, Wayback) | no | **Must (light)** |
| U12 | Asset expansion (subdomains, IP/ASN, ports, vhosts, cloud buckets) | no (C4 in-site only) | Should (scope-dependent) |
| U13 | Secrets/exposure scanning (git, JS, open dirs) | no | **Must (cheap)** |
| S1 | Proxy pool health + exit-geo consistency as data | partly (C2) | Should |
| S2 | Fingerprint pools | partly (C2) | Should |
| S3 | Tech → CPE/PURL → CVE/KEV/EPSS correlation | no (C5 stops at detection) | Should |
| S4 | Finding normalization + dedup | no | Should |
| S5 | Per-source scheduling calendars | no | Should |
| S6 | Data lifecycle: retention, PII, encryption, crypto-shredding | no | Should |
| S7 | RU/EN routing (IDNA `.рф`, WINDOWS-1251/KOI8-R, Accept-Language vs exit IP) | no | Should |
| S8 | Visual diffing for monitoring | no | Should |
| S9 | OOB callback infra (interactsh) — **nuclei phones home to `oast.*` by default** | no | **Decide explicitly** |
| D1 | Full WARC stack (Browsertrix/pywb) | no | Defer |
| D2 | MicroVM fleet orchestration | no | Defer (tiered) |
| D3 | Standalone policy server (OPA/Cedar) | no | Defer |
| D4 | Report generation (Ghostwriter/SysReptor) | no | Defer (felixCore is the consumer) |

**Internal gaps in the operator's 8:** C1 browser = itself an untrusted executor (hostile
pages — same containment as tools; downloads never executed); C2 needs fingerprint pools +
exit-geo consistency; C3 needs progress-based stall detection + dead-man's switch
(timeouts miss alive-but-idle); C6 needs a durable approval state machine + audit + budget;
C7 needs normalization + conditional GET + content dedup; C8 needs evidence hashes +
finding dedup.

## 2. Key tool tables (recalled, unverified)

- **Pre-flight:** Amass (v5 rewrite status ?), subfinder, crt.sh (flaky, backoff), Cert
  Spotter, Wayback CDX + gau/waybackurls, Common Crawl columnar index, Rapid7 Open Data,
  CIRCL pDNS, Shodan InternetDB, Censys/FullHunt/Validin/Silent Push free tiers.
  **Design-changing checks:** Let's Encrypt CT domain-redaction plan (2025, would decay
  CT-based discovery); RDAP-only bootstrap (2025-08) — check `.ru`/`.su` TCI RDAP.
- **Asset expansion:** httpx/dnsx, puredns/massdns (wildcard elimination), naabu (gated
  tier), cdncheck (don't scan CDN-shared IPs), feroxbuster --vhost, cloud buckets — add
  RU clouds (Yandex Object Storage, VK Cloud, Selectel, Cloud.ru) that Western tools miss.
- **Secrets:** trufflehog (`--only-verified` makes egress calls — policy decision), gitleaks,
  Nosey Parker, jsluice, webcrack (bundles/sourcemaps), git-dumper (invasive — gate),
  nuclei exposure templates. RU code hosts (GitFlic, hub.mos.ru) uncovered by Western scanners.
- **Evidence:** Playwright screenshots + `record_har_path` + tracing (base), warcio, CDP
  MHTML fallback, SingleFile (AGPL — separate container), pixelmatch/odiff for visual diff.
  Evidence bundle = manifest with SHA-256 per artifact + tool version + config hash +
  exit IP + run id + UTC; hash-chain per engagement. Model artifacts as W3C PROV-O
  entities + observations as STIX 2.1 observables (fits felixCore claim graph). RFC 3161
  TSA / OpenTimestamps optional for high-value.
- **Identity/sessions:** Crawlee SessionPool model (retire session on captcha / error
  score), Playwright storage_state, sops+age for vault. **Rule: untrusted tools never
  receive identities — only the in-house browser executor holds credentials, injected per
  run by the broker.** One identity = one exit IP = one persistent fingerprint. RU phone
  verification is a real constraint on account pools.
- **Orchestration plumbing:** Temporal (replay for triage), DBOS Transact (Postgres-only,
  smallest), Hatchet, Restate (licence check), Prefect 3 / Dagster (alternatives), Windmill
  (approval steps), APScheduler (calendars). Checkpoint patterns: Scrapy JOBDIR, Heritrix
  checkpoints, `nuclei -resume`, step memoisation keyed by (inputs+tool version+config
  hash). NOTE vs base-evaluation: Osmedeus covers scheduling/state-export but not durable
  replay — acceptable at solo scale, revisit if runs become long/critical.
- **Fail-fast as implemented (5 stages):** policy gate → environment probe (exit IP geo,
  DNS leak, clock skew) → canary run (≤5 URLs / 2 min, assert status mix + parse +
  artifacts) → ramp concurrency with abort on block signals → steady state with heartbeats,
  block counters, cost meters.
- **Observability:** OTel + Jaeger v2 single binary; VictoriaLogs (lighter than Loki);
  LiteLLM proxy (budgets/routing); **only the broker is instrumented** — one run = one
  trace, one tool call = one span; untrusted tools get stdout/stderr/exit/artifacts only.
- **Policy gate models to copy:** BBOT (`scope.prescreen/strict`, `report_distance`), ZAP
  Contexts (include/exclude + auth + users + sessions in one target object), GVM targets,
  Heritrix SURT scoping + hop limits, TIBER-EU abort criteria, bounty-targets-data (daily
  scope dumps). Policy record per target: allow/deny host+path regexes, methods, rate
  caps, active/invasive/destructive tiers, data handling, jurisdiction, **authority
  reference (RoE hash / bounty scope snapshot), expiry**; active tiers sealed until
  authority valid. Legal: RU УК 272/273 + 187-FZ КИИ, EU 2013/40, UK CMA, US CFAA —
  needs legal review.
- **Alerting:** ntfy self-hosted, topics per engagement, 4 message classes: page (severity),
  approval request **with action buttons**, daily digest, dead-man's alert. Approval state
  machine in the orchestrator. Healthchecks/Uptime Kuma as dead-man's switch.
- **OOB:** nuclei → ProjectDiscovery `oast.*` by default = third-party egress → self-host
  interactsh or `-ni`; DNS callbacks do NOT traverse an HTTP proxy (blind to our chokepoint).
- **Tech→CVE:** CPE/PURL → NVD/OSV → KEV → EPSS. Wappalyzer free dumps reportedly stopped
  2024 (verify) — affects `httpx -tech-detect` dataset freshness.

## 3. Sandbox/egress specifics (mechanisms)

**Trust domains:** T0 broker (orchestrator/policy/vault/keys) ← unreachable; T1 egress
proxy per run (MITM CA key, brokered tokens); T2 execution (untrusted tools + hostile
pages); T3 upstream exit (third-party proxy = untrusted observer). Secrets flow T0→T1
only; **tool API keys are injected by the proxy for allowlisted hosts — tools run with
dummy keys.**

**Network — one egress, no NAT:** `docker network create --internal --subnet 10.66.0.0/24
run-<id>` (internal = no masquerade, raw sockets have no path); mitmproxy container on
both run-net and egress-net, `ip_forward=0`; sandbox: `--network run-<id> --dns <proxy-ip>
--cap-drop=ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --pids-limit 128
--memory 1g --cpus 1 --user 65534:65534 -e HTTP(S)_PROXY=http://10.66.0.3:8080 image@sha256:digest`.
Residual gaps: bridge gateway = host (drop INPUT from sandbox bridges); never mount
docker.sock; never expose proxy admin port.

**Kill switch levels:** tool (TERM/KILL) → container → per-run iptables chain (insert
REJECT at top; kill proxy) → global nftables panic chain (hook priority -400, ahead of
Docker's chains; arm = add drop rule, disarm = flush; **must cover the proxy's own egress
bridge too**) → orchestrator pause. **Fail closed:** egress lives on a lease the broker
must refresh. Breaker state in broker only (sliding windows keyed by target+exit counting
403/429/captcha/5xx). Dead-man's switch: pause everything if operator doesn't check in N days.

**DNS:** no route → 53 unreachable; prefer **remote resolution at exit** (CONNECT carries
hostname; exit resolves — authoritative DNS sees exit's resolver). Docker embedded DNS
forwards to `--dns` — test `getent hosts` fails inside sandbox. DoH through proxy is fine
for anonymity but bypasses DNS-layer policy → enforce host rules at proxy CONNECT layer +
CIDR rules for IP-literals. Chromium `--host-resolver-rules="MAP * ~NOTFOUND"`, DoH off;
Firefox `socks_remote_dns=true`. Leak tests: `dig whoami.akamai.net`,
`o-o.myaddr.l.google.com`, ipleak.net.

**MITM profiles:** full-audit for tools (CA baked into images; CA key only in T1; env:
SSL_CERT_FILE/REQUESTS_CA_BUNDLE/NODE_EXTRA_CA_CERTS/CURL_CA_BUNDLE/GIT_SSL_CAINFO);
**metadata-only for the browser** (no decryption — MITM would replace the browser's TLS
fingerprint with mitmproxy's bot-like one; the browser's own HAR/trace is the detail).
Addons: scope allow by host, method allowlist, token-bucket per host, block
private/metadata ranges, strip client Authorization + inject brokered tokens, redact
sensitive params in logs, WARC via warcio. `mitmdump -w flows` + har_dump = evidence.
Tools that ignore proxy env → transparent redirect or `--mode wireguard` (NET_ADMIN).

**Runtime tiers (solo):** Tier A rootless Docker/Podman + per-run internal network +
hardened flags + gVisor where compatible; Tier B raw-socket/Chrome-needing tools on
disposable KVM VM or libkrun; Tier C the LLM agent's own shell commands under
bwrap/nsjail + same proxy. Notes: Chrome's inner sandbox vs Docker seccomp/AppArmor
(why `--no-sandbox` everywhere; custom profiles or microVM instead); Ubuntu 24.04
AppArmor userns restriction (verify); Docker 28 nftables backend (verify which backend
before writing rules); supply chain: pin by digest + SBOM + trivy/grype + build with
restricted egress (xz / Shai-Hulud lessons).

**Reference implementations:** Anthropic sandbox-runtime (bwrap/Seatbelt + proxy with
domain allowlist), OpenAI Codex CLI (Landlock+seccomp, network off), E2B infra
(Firecracker orchestration), BBOT docker_hardened modules, Docker sandboxes MCP.

## 4. Module contract (draft YAML — aligns with Osmedeus module YAML)

```yaml
id: nuclei
version: <pinned>
image: registry.local/nuclei@sha256:<digest>   # digest, never tag
capabilities: { network: egress-only, filesystem: [r:input, w:output],
                exec: false, browser: false, raw_sockets: false, identities: none }
risk: { mode: active, invasive: false, destructive: false, oob_callbacks: disabled }
resources: { cpu: 1, mem: 512Mi, pids: 128, disk: 2Gi, wall: 30m,
             egress: { reqs: 5000, bytes: 200Mi } }
contract:
  input:  { schema: targets.v1.json, mount: /job/in:ro }
  output: { findings: /job/out/findings.jsonl#finding.v1, artifacts: /job/out/artifacts/ }
  exit_codes: { 0: ok, 2: bad_input, 3: transient, 4: auth_required,
                5: blocked, 6: budget, 7: crash, 8: timeout }
  heartbeat: { kind: proxy-activity, stall_after: 120s }   # works for arbitrary tools
probe: { max_targets: 5, wall: 120s, assert: [http_200_ratio>0.5, artifacts_nonempty] }
```

Patterns to copy: BBOT typed events + flags (passive/active/safe/invasive/destructive) +
scope prescreen; nuclei typed findings + template signing; Crawlee labels + session
rotation; ZAP Contexts one-target-object; OpenCTI connector manifests with
`max_confidence_level`; DefectDojo per-tool parsers + dedup hash; Heritrix SURT + hop
limits; MCP tool annotations (`readOnlyHint`, `destructiveHint`) as the LLM-facing card.
Principles: ro input / wo output; fixed exit codes → no-retry/retry/escalate; heartbeats
synthesised from proxy activity; `destructive: true` requires per-run human approval;
deterministic job IDs for idempotent caching.

## 5. Gaps even comprehensive systems don't cover

- **Indirect prompt injection** on the orchestrator: crawled content is adversarial —
  spotlighting/quoting, capability tagging (CaMeL), injection classifiers, human approval
  for destructive actions.
- Jurisdiction-aware policy, cross-border data (GDPR vs 152-FZ localisation).
- Operator de-anonymisation (exit IP diversity, payment trails, broker not on Shodan).
- Evidence admissibility (hash chains, trusted timestamps, chain of custody).
- Silent failure (alive-but-stalled; dead-man's switch).
- Tool telemetry/callbacks (OAST, update checks, build-time downloads).
- Browser as untrusted executor (per-target containers; downloads never executed).
- RU coverage: IDNA, charsets, RU code hosts/clouds, RU anti-bot, Yandex search APIs.

## 6. Verification checklist (design-changing first)

1. Let's Encrypt CT redaction + Chrome CT policy; 2. RDAP bootstrap retirement, `.ru` RDAP;
3. Wappalyzer dataset licence/freshness; 4. Docker nftables backend default, Ubuntu 24.04
userns restriction, Podman pasta; 5. Restate/Hatchet/Temporal-SQLite status + licences;
6. Anthropic sandbox-runtime / Codex CLI / E2B infra / microsandbox repo facts;
7. Amass v5; 8. nuclei interactsh flags + template signing; 9. OTel GenAI conventions,
LiteLLM/Langfuse licences; 10. archive.org CDX stability; 11. UK CMA reform, EU TDM
(legal); 12. version pins + licences per tool before adoption.

Parent-session cross-checks already done: nuclei/httpx/subfinder/katana/cdncheck active
(MIT); trufflehog 30.1k AGPL active; SingleFile AGPL; changedetection.io active; gVisor
20.3k; Firecracker 38.6k; mitmproxy 47.7k; E2B 15.3k; microsandbox 9.5k; Temporal 25.1k;
Hatchet 8.5k; Amass moved to owasp-amass/amass (15.6k, custom licence notice).
