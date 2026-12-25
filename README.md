# Open-Source Threat Intelligence Command Center (`intelligence.shafiq.my`)

An open-source, zero-tracking **Threat Intelligence (TI), Vulnerability, Supply-Chain Advisory, PoC & IOC Command Center** built with **Next.js 15**, **TypeScript**, and Node's built-in **SQLite (WAL + FTS5)** engine.

- **Live Community Instance**: https://intelligence.shafiq.my
- **License**: [MIT](./LICENSE)

---

## Core Capabilities

- **Automated Hourly Multi-Source Ingestion (Persisted to Local SQLite WAL + FTS5)**:
  - **NIST NVD (API 2.0)**: CVEs, CVSS vectors, CWEs, and CPE 2.3 configurations (plus live on-demand fallback caching for historical CVE IDs).
  - **CISA KEV**: Known Exploited Vulnerabilities catalog, remediation due dates, required actions, and ransomware campaign indicators.
  - **FIRST EPSS**: Daily 30-day exploit probability and percentile scores via streaming gzipped CSV ingestion.
  - **GitHub Security Advisory Database (GHSA)**: Reviewed package advisories across `npm`, `pip`, `go`, `maven`, `rust`, `composer`, `nuget`, `rubygems`, and `actions`.
  - **Public Exploit & PoC Tracker**: Public GitHub proof-of-concept repositories mapped and cross-referenced to CVE records.
  - **Defanged C2 & Malware IOCs**: Live botnet C2s, malicious TLS certificates, and active C2 infrastructure from **abuse.ch Feodo Tracker**, **abuse.ch SSLBL**, and **C2IntelFeeds** out of the box (plus optional authenticated **ThreatFox**, **URLhaus**, and **MalwareBazaar** feeds), automatically RFC-defanged (`hxxps://`, `[.]`).
  - **Vendor & CERT Security Bulletins**: CISA, Microsoft MSRC, Google Project Zero, GitHub Security, Cloudflare, and threat research RSS/Atom feeds with automatic `CVE-YYYY-NNNN` extraction.
- **Interactive Stack Command Center**:
  - Compose your organization's stack in seconds using **1-click Blueprints** (*Modern Web*, *Cloud & Linux*, *Python & Data*, *Perimeter & SOC*, *macOS & Homelab*), **42 built-in technologies** across 5 domains (*Cloud & Infrastructure*, *Web & Network Security*, *Languages & Ecosystems*, *Frameworks & Apps*, *Databases & Endpoints*), or **custom vendor/product keyword watches** (`kw:<term>`).
  - Curate which **Feed Streams** (`CVEs`, `Advisories`, `Public PoCs`, `IOCs`, `Bulletins`) and **Signal Priorities** (`All Signals`, `CISA KEV`, `Has PoC`, `Critical & High`, `EPSS >= 30%`) appear in your workspace.
- **Zero-Data-Retention, Subnet Masking & Live Cryptographic Proof**:
  - **Zero User or Stack Storage**: Selected tech stacks live strictly in the visitor's own browser (`ti_stack`, `ti_streams`, `ti_signal` cookies/localStorage) or shareable URL. Zero user, session, or analytics tables exist in SQLite (verifiable live via `GET /api/v1/privacy`).
  - **Masked & Randomized Ephemeral Rate Limiting**: Client IPs are never stored in memory or disk. Transient rate-limit buckets (`120/min` default) mask IPs to `/24` (IPv4) or `/48` (IPv6) prefixes and hash them with `HMAC-SHA256` using an **hourly rotating 256-bit CSPRNG RAM salt** (`<= 60s` TTL).
  - **OPSEC & Transport Hardening**: Ships with `Strict-Transport-Security` (`preload`), `Referrer-Policy: no-referrer` (preventing external PoC/advisory clicks from leaking your stack URL), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `X-Privacy-Policy` headers.

---

## Quick Start (Local or Self-Hosted Deployment)

Requires **Node.js >= 22.5** (Node 24+ recommended for built-in `node:sqlite`) and **pnpm**. Zero native C++ compilation or external database containers are needed.

```bash
git clone https://github.com/shafiq-sohairi/intelligence-shafiq.git
cd intelligence-shafiq

cp .env.example .env
pnpm install

# 1. Initialize SQLite WAL + FTS5 schema and seed all 7 public threat feeds
pnpm ti:migrate
pnpm ti:seed

# 2. Build and start the production server (default port 3100)
pnpm build
pnpm start
```

For local hot-reload development, run `pnpm dev`.

---

## Configuring Your Own Domain & Branding (Self-Hosting)

When deploying in your own environment, edit `.env` (copied from [`.env.example`](./.env.example)). You do **not** need to edit any source code to run under your own URL or organization brand:

```dotenv
# Your canonical public URL (updates header/footer wordmark, API docs, cURL snippets,
# RSS 2.0 feed links, /api/health service name, and upstream feed User-Agent)
SITE_URL=https://cti.your-company.com
NEXT_PUBLIC_SITE_URL=https://cti.your-company.com

# Optional custom branding (automatically derived from SITE_URL when left blank)
SITE_NAME="Acme Threat Intelligence"
SITE_WORDMARK="cti.your-company.com"
MAINTAINER_NAME="Acme Security Engineering"
MAINTAINER_URL="https://your-company.com"
NEXT_PUBLIC_REPO_URL="https://github.com/shafiq-sohairi/intelligence-shafiq"

# Server port, SQLite file path & API rate limit
PORT=3100
TI_DB_PATH=./data/ti.sqlite
TI_RATE_LIMIT_PER_MIN=120
```

> **Note:** `SITE_URL` is read dynamically at request runtime on all server-rendered pages, RSS feeds, and API endpoints, so you can change domains in `.env` and restart `pnpm start` immediately. Setting `NEXT_PUBLIC_SITE_URL` to the same value before `pnpm build` ensures any client-bundled references match as well.

### Reverse Proxy / HTTPS Termination Examples

Run the Next.js server bound locally on `127.0.0.1:3100` (`PORT=3100 pnpm start`) behind your preferred TLS terminator:

**Caddy (`Caddyfile`)**:
```caddyfile
cti.your-company.com {
    reverse_proxy 127.0.0.1:3100
}
```

**NGINX**:
```nginx
server {
    listen 443 ssl http2;
    server_name cti.your-company.com;

    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:3100;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

---

## Automating Hourly Feed Ingestion

All threat feeds sync incrementally via a lockfile-protected CLI runner (`data/runner.lock` prevents overlapping runs while SQLite WAL mode serves concurrent web reads with `<1ms` latency).

```bash
pnpm ti:sync                      # Incremental sync across all 7 feeds (run hourly)
pnpm ti:sync --source=kev         # Sync one connector (kev|nvd|ghsa|pocs|epss|abusech|briefings)
pnpm ti:backfill                  # Resumable historical NIST NVD backfill cursor
```

**Example hourly `cron` entry (`crontab -e`)**:
```cron
0 * * * * cd /opt/intelligence-shafiq && pnpm ti:sync >> ./logs/runner.log 2>&1
```

### Optional Upstream API Keys

All 7 pipelines work out of the box with **zero API keys**. To increase historical backfill throughput or add authenticated abuse.ch feeds, set any of these optional keys in `.env`:

| Variable | Purpose | Where to Obtain |
| :--- | :--- | :--- |
| `NVD_API_KEY` | Raises NIST NVD rate limit 10x (`50 req/30s` vs `5 req/30s`) | https://nvd.nist.gov/developers/request-an-api-key |
| `GITHUB_TOKEN` | Raises GitHub GHSA & PoC search quota to `5,000 req/hr` | GitHub Settings -> Personal Access Tokens (read-only public) |
| `ABUSECH_AUTH_KEY` | Adds ThreatFox, URLhaus v2 & MalwareBazaar v2 alongside Feodo/SSLBL/C2Intel | https://auth.abuse.ch/ |

---

## Public JSON API & RSS 2.0 Feeds

Every API response exposes `X-Response-Time`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, `X-Privacy-Policy`, and CORS (`*`) headers.

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/privacy` | Live zero-PII traffic masking proof, rotating CSPRNG salt status, TLS posture & `sqlite_master` audit |
| `GET` | `/api/health` | Subsystem latency, dataset totals, and per-feed freshness telemetry |
| `GET` | `/api/v1/stats` | Summary counters (supports `?stack=`) |
| `GET` | `/api/v1/cves` | Paginated CVE query (`q`, `severity`, `kev`, `poc`, `ransomware`, `minEpss`, `stack`, `sort`, `page`, `pageSize`) |
| `GET` | `/api/v1/cves/:id` | Full cross-referenced CVE dossier JSON |
| `GET` | `/api/v1/exploits` | Public GitHub PoC repositories enriched with CVSS, EPSS & KEV flags |
| `GET` | `/api/v1/iocs` | Defanged Indicators of Compromise (`q`, `source`, `type`, `stack`, `includeUntagged`, `limit`) |
| `GET` | `/api/v1/stacks` | Canonical 42 technology stack IDs, presets, and live CVE counts |
| `GET` | `/feed/critical.xml` | RSS 2.0 feed of Critical CVEs (supports `?stack=`) |
| `GET` | `/feed/kev.xml` | RSS 2.0 feed of CISA KEV active exploits (supports `?stack=`) |
| `GET` | `/feed/exploits.xml` | RSS 2.0 feed of newly discovered public GitHub PoCs (supports `?stack=`) |

---

## Data Source Attributions

- [NIST National Vulnerability Database (NVD)](https://nvd.nist.gov/)
- [CISA Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST.org Exploit Prediction Scoring System (EPSS)](https://www.first.org/epss/)
- [GitHub Security Advisory Database (GHSA)](https://github.com/advisories)
- [abuse.ch (Feodo Tracker, SSLBL, ThreatFox, URLhaus, MalwareBazaar)](https://abuse.ch/)
- [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds)

## License

Released under the [MIT License](./LICENSE).
