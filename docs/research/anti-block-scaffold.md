# Scaffold: anti-block orchestration + captcha solving (research agent, 2026-12-16)

Source: research subagent blocked by lean-worker-guard (no live fetches). Model recall —
every tool refused; nothing below verified against 2025–2026 sources. Confidence flags
removed here; treat all as leads to verify. The agent's own framing preserved.

## A. Verification checklist (leads)

| Area | Leads |
|---|---|
| Fingerprinting | EnableSecurity/wafw00f; nuclei `http/technologies/` + `waf-detect`; projectdiscovery/cdncheck; Ekultek/WhatWaf; zmap/zgrab2 — check activity, license, and whether signatures cover DDoS-Guard, StormWall, Qrator, Yandex; wafw00f active mode sends attack-like payloads (risky on targets) |
| Per-vendor passive signals | Cloudflare (`cf-ray`, `cf-mitigated: challenge`, `__cf_bm`, `cf_clearance`); DataDome (datadome cookie, captcha-delivery host); Akamai (`_abck`, `bm_sz`, `ak_bmsc`); HUMAN/PerimeterX (`_px*`, `X-PX-Authorization`); Imperva (`visid_incap_*`, `incap_ses_*`, `nlbi_*`, `X-Iinfo`); Yandex SmartCaptcha (smartcaptcha.yandex.net) |
| Taxonomy | Crawlee SessionPool (`blockedStatusCodes`, `maxErrorScore`); Scrapy stats; ScrapeOps monitoring; Zyte API fields; FlareSolverr error classes — no OSS standardizes block classes known to the agent |
| Human-like | Xetera/ghost-cursor; rebrowser-patches (`Runtime.Enable` leak); Kaliiiiiiiiii-Vinyzu/patchright; camoucat; nodriver; SeleniumBase UC mode; berstend/puppeteer-extra stealth — public benchmarks 2024–2026 on which behaviors matter: to find |
| Pacing | Scrapy AutoThrottle + RANDOMIZE_DOWNLOAD_DELAY; Crawlee maxRequestsPerMinute; StormCrawler adaptive scheduler; Nutch adaptive fetch; heritrix politeness; `golang.org/x/time/rate`; AWS backoff+jitter; does Yandex honor Crawl-delay (RU relevance) |
| Transport mimicry | lexiforest/curl-impersonate; lexiforest/curl_cffi (`extra_fp`); bogdanfinn/tls-client; refraction-networking/utls; CycleTLS; rquest/wreq (license changed?); FoxIOLLC/ja4; salesforce/ja3 — Chrome preset coverage; SOCKS5 remote-DNS behavior with tor |
| Captcha | 2Captcha/RuCaptcha (in.php/res.php, pingback); Anti-Captcha (createTask/getTaskResult); CapSolver; YesCaptcha; NoCaptchaAI; ddddocr; QIN2DIM/hcaptcha-challenger; FlareSolverr — prices, latency, Turnstile + Yandex SmartCaptcha support, webhooks; ddddocr accuracy; audio routes alive?; FlareSolverr vs DDoS-Guard |
| Operator minting | NanmiCoder/MediaCrawler (operator solves slider, cookies reused — NOTE: repo ARCHIVED 2026-12, parent-session check); g1879/DrissionPage; CapSolver/2Captcha browser extensions — human-in-the-loop modes? |
| Integrated loops | Crawlee; omkarcloud/botasaurus; Scrapling; scrapy-rotating-proxies; Bright Data Web Unlocker, Zyte API, ScrapFly, ZenRows, Scrapeless — do any publish their decision loop / per-request "solution used" logs? |

## B. Proposed control loop (skeleton, untested)

`fingerprint (passive first) → classify block → pace per host and lane → solve async →
escalate → feed outcome back`

**Block taxonomy proposal**

| Class | Signals | Response | Escalation |
|---|---|---|---|
| DNS / transport block | Reset after SNI; NXDOMAIN on one lane only | Re-probe from another exit | Lane-type ban for host |
| Geo / ASN block | 451, region redirect, tor exits failing only | Route to allowed geo / non-tor lane | Operator if no lane works |
| Hard 403 | WAF block page, no challenge script | Exponential backoff, lower concurrency, rotate identity | Non-tor lane, then park |
| Rate limit | 429 ± `Retry-After` | Honor Retry-After, AIMD on host budget | Reduce global concurrency if clustered |
| JS challenge | Challenge HTML on 403/429/503, sensor cookie | Mint clearance cookie on a solver lane, async | Park URL until cookie arrives |
| CAPTCHA interstitial | Widget/API error identifies type + sitekey | Queue token mint, async | Operator queue |
| Soft content poisoning | 200 with empty/truncated/placeholder body | Per-target fixture canary | Treat as block, re-fingerprint |
| Shadow-ban | 200 with drifted result counts | Canary queries, drift alert | Human review |
| Auth wall | Redirect to login | Stop | Operator + credential store |

**Async token pipeline proposal**

1. Key every token/cookie by (site, captcha type, sitekey, action, exit IP, user agent,
   fingerprint).
2. Pre-solve only types predicted by fingerprinting, within budget.
3. Store with TTL; use well before expiry (recalled: reCAPTCHA ~120 s, Turnstile ~300 s —
   verify in vendor docs).
4. Never block: park the URL with a deadline; scheduler moves on to other targets.
5. Verify acceptance after injection; record per solver.
6. Operator queue: human solves in a browser that egresses the SAME lane, so the minted
   cookie is exit-IP-consistent when reused.

**Assumptions to verify first**

- Clearance cookies bound to exit IP + UA (sometimes TLS fingerprint) → solving on a
  commercial API or rotating tor circuit may be wasted.
- Tor exits widely flagged → solve-requiring sites go on sticky non-tor lanes.
- Active WAF probes (wafw00f active mode) send attack-like payloads and may trip blocking.

## C. Gaps to build (agent's assessment)

1. Block-class detector mapping vendor signatures → taxonomy (no standard vocabulary).
2. Lane-aware identity store for cookies/tokens keyed by exit IP.
3. Pacer that reacts to block class, not just latency.
4. Operator minting UI/extension.
5. Solver outcome telemetry feeding solver selection.
