# Scaffold: site structure, fingerprinting, delta storage (research agent, 2026-12-16)

Source: research subagent blocked by lean-worker-guard (no live fetches — its tool calls
were refused). Content is model recall with confidence tags: [H] rely / [M] verify / [L]
lead only. Cross-checks done in the parent session are marked at the bottom.

## Executive summary (agent's)

1. Structure — take: katana (primary crawler), gospider (cross-check), protego +
   Scrapy SitemapSpider patterns for robots/sitemap parsing, jsluice (JS endpoints).
2. Structure — build: route-pattern miner and a persisted site graph. No mainstream OSS
   crawler emits a site-map graph; katana's JSONL is the only one giving edges
   (source → endpoint) [M].
3. Fingerprint — take: Wappalyzer rule set via httpx `-tech-detect` (license check first),
   WhatWeb for aggressive version probes, Nuclei tech templates selectively.
4. Fingerprint — build: bundle-level dependency/version extraction, evidence/confidence
   model, detector-run bookkeeping (absence of a tech must be meaningful).
5. Delta — take: trafilatura (+justext fallback), diff-match-patch/difflib, SQLite WAL as
   system of record, content-addressed blobs, DuckDB as read-only analytics sidecar.
6. Delta — build: the visit entity, four-state page status (not visited / unchanged /
   changed / gone), block-level deltas with change kinds. Postgres only when concurrent
   writers appear.
7. WARC: not the primary store; optional cold tier for high-value targets. Raw HTML +
   headers as content-addressed blobs first; migration to WARC later is mechanical
   with warcio.
8. Pre-visit — take: crt.sh JSON, Wayback CDX, Shodan InternetDB, urlscan search, Common
   Crawl index, subfinder. Wayback `digest` = free multi-year change timeline per URL [H].
9. Pre-visit — build: the pre-flight aggregator (no OSS packages these into a structured
   report; reconFTW/reNgine produce lists).
10. Pipeline: preflight → plan → probe → fingerprint → crawl → snapshot → derive → diff →
    emit evidence bundle.
11. Dossier precedents: reNgine (scan-stamped rows), SpiderFoot (event graph with parent
    refs), ArchiveBox (Snapshot + ArchiveResult), Crawljax (state-flow graph), Amass
    `track`, CDX (urlkey+timestamp+digest).
12. Container boundary: untrusted tools never write to the DB — each container emits an
    append-only JSONL bundle with tool version + output digest; host-side process ingests.

## Site-structure discovery

| Tool | License | Output model | Fit |
|---|---|---|---|
| katana | MIT [H] | JSONL per endpoint: `endpoint`, `source`, `tag`, `attribute`, `value` [M] — edge list | **Take** as primary (only crawler with edge provenance) |
| gospider | MIT [M] | flat url/subdomain/js lists; `--sitemap --robots` | cross-check only |
| Photon | unclear | JSON urls/scripts/intel | skip (stale ~2021 [M]) |
| Scrapy | BSD-3 [H] | items; `RFPDupeFilter`/`w3lib.canonicalize_url`; SitemapSpider; RobotsTxt middleware | take patterns/libraries, not the engine |
| protego | BSD-3 [M] | robots: can_fetch, crawl_delay, sitemaps [H] | take |
| ffuf | MIT [H] | matches; `-ac` auto-calibration | take, opt-in + budget-capped |
| feroxbuster | MIT [H] | matches; wildcard canary filtering | alternative to ffuf |
| arjun | GPL-3 [M] | parameter names via response diffing | take, budget-capped |
| Param Miner (Burp) | proprietary-free | batched param candidates | algorithm reference |
| LinkFinder | unclear | regex over beautified JS | skip → jsluice |
| jsluice | MIT [M] | URLs with query pairs/method/source offsets; secrets via YARA | **take** |
| sourcemapper | unclear | file tree from `.map` sources | take or reimplement (small) |
| Crawljax | Apache-2 [M] | state-flow graph (DOM states × clickables) | reference for SPA site-as-graph |
| Crawlee | Apache-2 [H] | request queue; labels+router (hand-written route templates) | reference |
| ZAP | Apache-2 [H] | sites tree in STRUCTURE table (parent,name,url,method,history ref); structural modifiers | reference for persisted site tree |
| Screaming Frog | proprietary | URL rows + link tables + Crawl Comparison | commercial reference for delta views |

**katana → site graph:** JSONL record ≈ `{"endpoint":..., "source":..., "tag":...,
"attribute":...}` = directed labelled edge. Flags: `-kf` (robots/sitemap harvest), `-jc`
(headless event-listener crawl), `-aff` (form fill), `-passive` (archive sources), rate
limits. Gaps: no anchor text, no page position, no param mining, no route templates, no
persistence; sitemap entries without `<loc>` order/lastmod.

**Mature-structure models:** ZAP = host→path→leaf tree pointing at stored
requests; Crawljax = normalized DOM states × clickable edges (right for SPAs);
Crawlee = hand-labeled route templates + router; Screaming Frog = path tree + link
graph. Academic anchor: RoadRunner / EXALG (template inference over page collections).

**Route-pattern miner (to build):**
1. canonicalize (lowercase host, sort query, drop fragment, strip `utm_*`, `fbclid`,
   `gclid`, `ysclid`);
2. classify path segments: literal / numeric id / uuid / date / hash / slug / file;
3. replace non-literals with typed tokens → `/goods/{id}/reviews`;
4. query → sorted param-name set; flag pagination params (`page`, `p`, `offset`, `start`,
   `PAGEN_1` for Bitrix);
5. merge patterns with support ≥ 2 (≥ 1 when from sitemap.xml);
6. store per pattern: example URLs, cardinality, first_seen_visit, last_seen_visit.

**Self-describing endpoints to harvest before any brute force [H]:** `/openapi.json`,
`/swagger.json`, `/v3/api-docs`, GraphQL introspection, `/wp-json/`, Drupal `/jsonapi/`,
Spring `/actuator/mappings`, CRA `asset-manifest.json`, Next `_buildManifest.js`,
service-worker precache manifests; RU: OpenCart `route=` values are controller routes [M].

**Brute-force rules:** only after passive harvest + structure learning; 404 calibration
(ffuf `-ac`); wordlist from the site's own vocabulary (JS tokens, sitemaps, Wayback);
honor Crawl-delay, ~1 req/s default, backoff on 429/503; hard request budget per visit;
skip where robots disallows and the engagement wants low footprint.

## Technology fingerprinting

| Tool | License | Output | Fit |
|---|---|---|---|
| Wappalyzer rules | verify before vendoring [L] | rules: cats/html/js/dom/scripts/meta/headers/cookies/css/xhr/url + implies/requires/excludes + confidence + version + cpe [M] | take data (license!) |
| wappalyzergo | MIT [M] | tech→{version,confidence} from headers+body only | take via httpx |
| httpx | MIT [H] | JSONL: status/title/tech/webserver/cdn/favicon mmh3/JARM/TLS/headers | **take** as prober |
| WhatWeb | GPL-2 [M] | passive+aggressive plugins, JSON with `certainty` | take (aggressive probes) |
| Nuclei tech templates | MIT? | tech-detect + version extraction | take selectively |
| ObserverWard | MIT? [L] | YAML rules merging FingerPrintHub+Wappalyzer [L] | evaluate (RU/CMS coverage?) |
| FingerPrintHub | unclear | header/body/favicon-hash rules | data source |
| Retire.js | [L] | hash/version signatures for JS libs | reference |
| Shodan/Censys/Netlas/BuiltWith | commercial | `http.components` (name/version) [H] | passive pre-flight only |
| OWASP Dependency-Check | Apache-2 [H] | evidence (type, source, value, confidence) | reference for evidence model |
| npm registry API | public | versions, dist-tags, time | version → release date |

**Wappalyzer deep-dive [M]:** rule surfaces = body, script URLs, DOM selectors, computed
CSS, meta, headers, cookies, cert issuer; `implies/requires/excludes` = dependency graph;
version = capture group bound with `\;version:\1`; CPE prefix `cpe:2.3:a:vendor:product`
= join key to CVE feeds. httpx evaluates headers+body only (no dom/css/js rules) → lower
recall; run a headless pass for high-value targets. Versions are noisy → treat as evidence
with confidence, not facts.

**Version-precision ladder:** (1) explicit strings (meta generator, `ng-version`, WP
`?ver=`, `X-Powered-By`, `Server`, banner comments); (2) known-build matching (WP
checksums API, static-file hashes per release); (3) opaque build identity (hashed asset
names, ETag, buildId → deploy detection); (4) behavioural (header order, JA3/JA4, H2
settings, error-page hash, favicon mmh3).

**Bundle-level extraction (to build):** collect scripts → resolve
`//# sourceMappingURL=` → fetch `.map` → `node_modules/<pkg>/` paths give deps;
`sourcesContent` may carry bundled package.json with version; CDN URLs with versions are
exact; runtime regexes (`VERSION =`, `moment.version`, `Vue.version`, `jQuery.fn.jquery`);
sorted hashed-asset filenames = **deployment fingerprint** (change = new deploy); resolve
versions to release dates via npm; counter pivots (Yandex Metrica, GTM/GA, LiveInternet,
top100 IDs) cluster related sites.

## Delta storage and change detection

changedetection.io (Apache-2, reference) = per-URL watches, filter chain, text history;
urlwatch (BSD-3, reference) = same shape + SQLite history; ArchiveBox = Snapshot +
ArchiveResult pattern; browsertrix-crawler = WARC 1.1 + pages.jsonl + QA image diff
(optional cold tier); warcio (take if WARC); Common Crawl CDX identity model
`urlkey timestamp {digest, length, offset, filename}`; trafilatura = primary content
extractor (None for non-article), justext = fallback (Russian stoplist [H]);
diff-match-patch/difflib + rapidfuzz/datasketch = diff machinery; SQLite WAL = system of
record (JSON1, FTS5 — no RU stemmer, use trigram [M]); DuckDB = read-only analytics.

**Delta ladder (stop at first "changed", cheapest first):**
0. conditional GET (`If-None-Match`/`If-Modified-Since`; 304 = no body; weak validators
   common on dynamic sites [M]);
1. raw-body SHA-256 (content-addressed; unchanged page = zero storage);
2. normalized-HTML hash (drop scripts/styles/comments/nonces/whitespace);
3. main-content hash (trafilatura → justext fallback);
4. block-level diff (SequenceMatcher over lines/block hashes → edit script; word hunks
   inside replaced blocks);
5. change classification (new contact, price, form, nav link, third-party script origin,
   status).

**Event-sourcing pattern:** page_snapshot / tech_observation append-only keyed by visit;
current state = latest per key; SCD-style first_seen_visit/last_seen_visit; absence of a
tech is evidence only if detector_run shows the detector ran on that scope that visit.

## Pre-visit intelligence

crt.sh JSON (flaky, cache [H]); Wayback CDX
(`fl=timestamp,original,statuscode,mimetype,digest&collapse=urlkey`) — per-URL change
timeline from digest; Common Crawl index + Range GET; Shodan InternetDB
(`internetdb.shodan.io/<ip>`, keyless: ports/cpes/vulns); urlscan.io search (passive DOM,
tech, screenshots); subfinder (passive subdomains); Amass (passive-first staging, `track`
deltas); theHarvester (emails/hosts). Pre-flight report = cert history + Wayback URL set
grouped into route patterns + digest timeline + status-code timeline (when paths
appeared/died) + search-engine/urlscan tech sightings + Shodan/Censys components. Active
run then verifies and fills gaps.

## Pipeline shape

preflight → plan (seeds = Wayback/CC/urlscan/sitemap/robots; route patterns; budgets) →
probe (1 req/host: status, headers, TLS, redirects, robots, sitemap) → fingerprint
(passive, then justified active) → crawl (katana; gospider cross-check; headless for SPAs)
→ snapshot (blobs) → derive (text, hashes, route assignment, JS endpoints, tech) → diff →
emit JSONL bundle → host ingest → SQLite → knowledge platform.

## Target-dossier data model (draft SQL, from the agent)

```sql
target(id, kind, name, scope_rules_json, created_at)
visit(id, target_id, phase, started_at, finished_at, proxy_id,
      tools_json, budgets_json, stats_json, bundle_sha256)
page(id, target_id, url_key)
route_pattern(id, target_id, template, method, param_names_json, kind,
              pagination_flag, cardinality, first_seen_visit, last_seen_visit)
page_route(page_id, pattern_id)
blob(sha256, media_type, size, first_visit, storage, path)
page_snapshot(id, page_id, visit_id, final_url, status, headers_sha, body_sha,
              norm_html_sha, content_sha, text_sha, etag, last_modified, fetch_ts)
edge(id, from_page_id, to_url_key, kind, anchor_text, attr, position,
     first_visit, last_visit)
detector_run(visit_id, detector, version, scope, status, pages_covered)
tech(id, key, name, vendor, cpe, category)
tech_observation(id, target_id, scope_key, tech_id, version, version_precision,
                 detector, surface, confidence, first_seen_visit, last_seen_visit)
page_delta(from_snap, to_snap, stage, kind, change_ratio, hunks_json, classified_json)
visit_delta(visit_id, prev_visit_id, new_pages, gone_pages, changed_pages,
            unchanged_pages, patterns_added, patterns_removed, tech_added, tech_removed,
            deploy_changed)
evidence_link(id, visit_id, subject_type, subject_id, claim, blob_sha, locator,
              extractor, confidence, observed_at)
```

Delta semantics: page status four-state (not visited ≠ unchanged ≠ changed ≠ gone; pages
age out after N misses or 410); unchanged page costs one snapshot row; observations close
only when the same detector ran on the same scope; edges carry first/last visit; every
observation/delta points at blob hash + locator (byte range / CSS selector / header name /
JSON pointer). STIX 2.1 `software` + `sighting` shapes fit if felixCore wants STIX [H].

## Gaps to build (agent's list)

1. Route-pattern miner with persisted patterns and cardinality deltas.
2. Site-graph store (katana emits edges; nothing stores anchors/positions).
3. Four-state page status + visit entity.
4. Block-level delta storage with change kinds.
5. Detector-run bookkeeping (valid negative tech evidence).
6. Self-describing-endpoint harvester → route patterns.
7. Frontend dependency/version extractor from bundles + source maps.
8. Pre-flight aggregator producing one structured dossier.
9. Tool-output normalizer at the untrusted boundary (schema validation, provenance, no
   DB access from containers).
10. RU pattern pack: Bitrix, OpenCart, Tilda, DLE, UMI; `PAGEN_1` pagination; Yandex
    counter pivots.

## Cross-checks done in the parent session (GitHub API, 2026-12-16)

katana ✓ 18.0k MIT active; httpx ✓ 10.8k; subfinder ✓ 15.0k; nuclei ✓ 33.8k; gau ✓ 5.2k;
trafilatura ✓ 7.3k Apache active; changedetection.io ✓ 36.5k Apache active; WhatWeb ✓
7.1k GPL-2 active; wappalyzergo — not checked; Wappalyzer OSS repo — no README on
main/master/dev (defunct/commercial); browsertrix ✓ 510 active; karton ✓ 490 active;
j3ssie osmedeus / rengine / bbot / artemis / sn0int / CVEngine / redamon — verified in
market-landscape.md §2.
