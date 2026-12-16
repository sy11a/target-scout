# L1 — Dossier ingest v0 (spec, 2026-12-17)

The trusted-side reader of box bundles (module contract §3) and the single
writer of the dossier store (D8). This is vertical-slice leg L1
(`vertical-slice.md`): no boxes needed — synthetic fixtures stand in for box
output. Everything synthetic; leak wall absolute.

## Product

A .NET 11 console tool (same SDK as felixCore: 11.0.100) in this repo:

```
src/TsDossier/TsDossier.csproj        # the tool
src/TsDossier/…                       # sources
tests/TsDossier.Tests/…               # xunit; fixtures under tests/fixtures/bundles/
Directory.Build.props                 # nullable enable, warnings-as-errors, langlatest
```

CLI (deterministic, stable exit codes 0/1/2 like gatekit):

```
ts-ingest ingest <bundle-dir> --dossier <path.db> [--target <name>]
ts-ingest verify  <bundle-dir>              # validate + hash-check only, no store
ts-ingest verify-store <dossier.db>         # custody re-check of every sealed blob
```

- exit 0 = done; 1 = rejected records/bundle (list each rejection as one line,
  `reject: <reason> @ <json-path or blob>`); 2 = usage/config error (missing
  paths, corrupt manifest, store locked).

## Bundle contract (implemented from module-contract §3)

- `manifest.json`: required keys `module, module_version, image_digest, run_id,
  started_utc, finished_utc, exit_code, tool_versions, config_hash,
  lane_fingerprint, counts{records, artifacts}, sha256{findings.jsonl +
  every artifact file}`. Unknown keys = reject (schema drift). UTC parse
  strict (`yyyy-MM-ddTHH:mm:ssZ`). `counts` recomputed — mismatch = reject.
- `findings.jsonl`: one object per line; required `type, subject, observed_at,
  value, locator, confidence, evidence{blob_sha, media_type, bytes},
  source_tool, source_version`; unknown keys = reject; `type` must be in the
  v1 vocabulary: `dns_record | http_response | tech_observation | page_snapshot
  | tls_observation | url_edge` (vocabulary grows by spec change, not locally).
- Trusted-side re-validation per record: subject/value/locator lengths capped
  (subject 512, value 4096, locator 1024), NO control characters anywhere,
  `subject` must normalize as URL or hostname (IDNA round-trip; skip for
  `page_snapshot` locator which is a CSS/JSON pointer), `confidence` ∈ [0,1],
  `observed_at` strict UTC, `evidence.bytes` == actual artifact size,
  `evidence.blob_sha` == actual sha256.
- Artifacts: copied into the store's blob area content-addressed (`sha256`
  name), then custody-sealed.

## Dossier store (SQLite, WAL, one file per engagement)

v1 tables (trimmed from the scaffold draft):

```sql
targets(id INTEGER PK, name TEXT UNIQUE, created_utc TEXT)
visits(id INTEGER PK, target_id INT→targets, bundle_sha TEXT UNIQUE,
       manifest_json TEXT, ingested_utc TEXT)
findings(id INTEGER PK, visit_id INT→visits, type TEXT, subject TEXT,
         value TEXT, locator TEXT, confidence REAL, observed_at TEXT,
         source_tool TEXT, source_version TEXT)
evidence_links(id INTEGER PK, finding_id INT→findings, blob_sha TEXT,
               media_type TEXT, bytes INT, sealed_at TEXT)
blobs(sha256 TEXT PK, media_type TEXT, bytes INT, first_visit INT,
      custody_seal TEXT)     -- seal = sha256 of (sha || bytes) computed at ingest
meta(key TEXT PK, value TEXT)  -- schema_version = 1
```

- WAL on; every ingest in ONE transaction (bundle rejected = store untouched);
  `bundle_sha` unique = idempotent re-ingest of the same bundle (second run:
  exit 0, one `skip: already ingested` line, store byte-identical).
- `verify-store`: recompute every blob's seal + bytes; any mismatch = exit 1
  with `custody: MISMATCH <sha>` lines.

## Normalization (applied on ingest, stored normalized)

- URL subject: lowercase scheme/host, strip default ports, sort query params,
  drop fragment + tracking params (`utm_*`, `fbclid`, `gclid`, `ysclid`),
  IDNA → ASCII host.
- Hostname subject: lowercase, IDNA → ASCII, trailing dot stripped.

## Tests (must exist; fixtures synthetic)

- good bundle → ingest 0, rows present, blobs sealed, re-ingest idempotent;
- unknown finding type / unknown manifest key / count mismatch / control char /
  oversize value / bad UTC / blob sha mismatch / artifact bytes mismatch → 1
  with the exact reject line;
- corrupt manifest JSON → 2; locked store → 2;
- normalization cases (IDNA host `пример.испытание` → xn-- style ASCII, tracking
  params dropped, default port dropped);
- verify-store tamper → 1 with MISMATCH line.
Fixture generator: a small C# helper or checked-in fixture files (hand-written
JSONL + sha-computed artifact files committed as fixtures).

## Boundaries

- No engagement data — fixtures synthetic (example.com, RFC 5737/3849).
- No felixCore dependency (the emitter is L5 and negotiates its contract then).
- Deterministic output lines; no wall-clock bytes except `ingested_utc` /
  `sealed_at` stored values (ISO UTC now — stored, not printed in rejections).
