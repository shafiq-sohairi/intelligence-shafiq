# Shafiq Threat Intelligence (`intelligence.shafiq.my`)

An open-source **Threat Intelligence (TI), Vulnerability, Exploit & IOC Reference Platform** built with **Next.js 15**, **TypeScript**, and Node's native **SQLite (WAL + FTS5)** engine.

Live public instance: **https://intelligence.shafiq.my**

---

## Core Capabilities

- **Multi-Source Open CTI Aggregation**:
  - **NIST NVD (API 2.0)**: CVEs, CVSS v4.0 / v3.1 / v3.0 / v2.0 vectors, CWEs, and CPE 2.3 product configurations, with live on-demand fallback lookup.
  - **CISA KEV**: Known Exploited Vulnerabilities catalog, remediation deadlines, required actions, and ransomware campaign flags.
  - **FIRST EPSS**: Daily Exploit Prediction Scoring System 30-day probability & percentile scores via streaming gzipped CSV sync.
  - **GitHub Advisory Database (GHSA)**: Supply-chain advisories across `npm`, `PyPI`, `Go`, `Maven`, `Cargo`, `Composer`, `NuGet`, and `RubyGems`.
  - **Public Exploit & PoC Tracker**: GitHub Proof-of-Concept repositories mapped directly to CVE identifiers.
  - **abuse.ch IOC Feeds**: ThreatFox C2 indicators, URLhaus malware distribution URLs, and MalwareBazaar sample SHA256 hashes (automatically defanged).
  - **Security Vendor & CERT Bulletins**: CISA, Microsoft MSRC, Google Project Zero, GitHub Security, Cloudflare Security, and threat research feeds with automatic `CVE-YYYY-NNNN` entity linking.
- **"My Tech Stack" Personalized Filtering**:
  - Zero-signup selector across **42+ technologies** and **5 role presets** (*Modern Web*, *Cloud & Linux*, *Python & Data*, *Perimeter & SOC*, *Self-Hosted*).
  - Scopes dashboards, CVE search, package advisories, PoC trackers, vendor bulletins, shareable links (`?stack=docker,nextjs,postgresql`), and **personalized RSS feeds** (`/feed/critical.xml?stack=docker,nginx`).
- **Transparent Public REST API & Live Health Telemetry**:
  - Read-only open endpoints with `X-Response-Time`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, `X-Data-Last-Synced`, and CORS (`*`) headers on every call.
  - Live endpoint prober and upstream feed SLA dashboard at `/status` and `/api/health`.
  - Interactive live API request tester at `/api-docs`.

---

## Quick Start (Self-Hosting / Local Development)

Requires **Node.js >= 22.5** (Node 24+ recommended) and **pnpm**.

```bash
cp .env.example .env
pnpm install

# Initialize SQLite WAL + FTS5 schema and seed live public TI feeds
pnpm ti:migrate
pnpm ti:seed

# Start development server
pnpm dev
```

### Production Build & Scheduled Sync

```bash
pnpm build
pnpm start                        # Starts production HTTP server

pnpm ti:sync                      # Incremental sync across all configured feeds (schedule hourly via cron/systemd)
pnpm ti:sync --source=kev         # Sync a single connector (kev|nvd|ghsa|pocs|epss|abusech|briefings)
pnpm ti:backfill                  # Resumable historical NVD backfill cursor
pnpm test                         # Run unit & SQLite FTS5 integration suite
```

---

## Public API & Syndication Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Subsystem latency, dataset counts, and per-feed freshness report |
| `GET` | `/api/v1/stats` | Summary counters (supports `?stack=`) |
| `GET` | `/api/v1/cves` | Faceted CVE search (`q`, `severity`, `kev`, `poc`, `ransomware`, `minEpss`, `stack`, `sort`, `page`, `pageSize`) |
| `GET` | `/api/v1/cves/:id` | Enriched CVE dossier JSON |
| `GET` | `/api/v1/exploits` | Public PoC repositories enriched with CVSS, EPSS, and KEV context |
| `GET` | `/api/v1/iocs` | Defanged Indicators of Compromise (`q`, `source`, `type`, `limit`) |
| `GET` | `/api/v1/stacks` | Supported technology stack slugs, presets, and CVE counts |
| `GET` | `/feed/critical.xml` | RSS 2.0 feed of Critical CVEs (supports `?stack=`) |
| `GET` | `/feed/kev.xml` | RSS 2.0 feed of CISA KEV additions (supports `?stack=`) |
| `GET` | `/feed/exploits.xml` | RSS 2.0 feed of newly discovered GitHub PoCs (supports `?stack=`) |

---

## Data Source Attributions

- [NIST National Vulnerability Database (NVD)](https://nvd.nist.gov/)
- [CISA Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST.org Exploit Prediction Scoring System (EPSS)](https://www.first.org/epss/)
- [GitHub Advisory Database (GHSA)](https://github.com/advisories)
- [abuse.ch ThreatFox, URLhaus & MalwareBazaar](https://abuse.ch/)

## License

Released under the [MIT License](./LICENSE).
