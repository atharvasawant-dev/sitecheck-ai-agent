# SiteCheck — Autonomous Lead Discovery & UI/UX Audit Agent

**SiteCheck** is a local, safe, passive website audit dashboard paired with an autonomous **n8n Cloud** lead-discovery and outreach workflow. It finds public business websites via OpenStreetMap, respects `robots.txt` and strict rate limits, scores both **technical hygiene** and **UI / customer-attraction quality (0–100)**, and prepares polite, human-in-the-loop **Gmail Drafts** — with zero paid APIs and zero personal PII scraping.

---

## Problem & Solution

Small and local businesses often lose visitors because of unclear hero headlines, missing calls-to-action, cluttered navigation, aging styling, slow responses, or missing social preview tags — yet most outreach tools rely on aggressive scanners, expensive APIs, or scraped personal contact lists.

**SiteCheck solves this responsibly:**
- Runs a **zero-dependency Node.js Neo-Brutalist dashboard** (`http://127.0.0.1:3000`) for instant single-URL deep checks (including sites that block cloud IPs behind WAF rules) and a unified control plane for batch & auto-discovery runs.
- Orchestrates an **autonomous n8n workflow** (`n8n/sitecheck-agent-workflow.json`) that discovers businesses via free OpenStreetMap APIs (**Nominatim** + **Overpass** with mirror fallback), pauses 2 seconds between sites, audits each homepage passively, sorts the weakest UI opportunities first, deduplicates domains in an n8n Data Table (`sitecheckOutreachLog`), and creates ready-to-review **Gmail Drafts** every morning at **9:00 AM IST**.

---

## Architecture & Flow

```text
                       ┌──────────────────────────────────────┐
                       │   Local Dashboard (127.0.0.1:3000)   │
                       │  • Single URL Audit (/api/audit)     │
                       │  • Auto-Find Leads (n8n webhook)     │
                       │  • Batch Audit up to 10 URLs (n8n)   │
                       │  • CSV Export & Local History        │
                       └──────────────────┬───────────────────┘
                                          │ POST /webhook/sitecheck-agent
                                          ▼
┌─────────────────────┐        ┌─────────────────────────────────────────┐
│ Daily 9:00 AM IST   │───────▶│          n8n Cloud Workflow             │
│ Schedule Trigger    │        │  1. Normalize Mode (Batch / Discover)   │
│ (rotates niche/city)│        │  2. OSM Nominatim + Overpass API        │
└─────────────────────┘        │     (synonym mapping + mirror fallback) │
                               │  3. Filter socials & cap max 10 sites   │
                               │  4. Loop 1 site/batch + Wait 2 seconds  │
                               │  5. Check robots.txt first (skip if /)  │
                               │  6. Single passive GET (10s timeout)    │
                               │  7. 12-Point Audit + UI Score (0–100)   │
                               │  8. Sort weakest UI score first         │
                               └──────────┬──────────────────┬───────────┘
                                          │                  │
                         Webhook Response │                  │ Outreach Branch (uiScore < 75
                         (JSON Lead Array)│                  │ & generic role-based email)
                                          ▼                  ▼
                              Dashboard Lead Cards   Data Table Dedup Guard
                              + Copyable Drafts      (sitecheckOutreachLog)
                                                             │
                                                             ▼
                                                     Gmail Draft Creation
                                                     (Max 5/day, human review)
                                                             │
                                                             ▼
                                                     Log Drafted Domain
```

---

## What It Audits (12 Passive Checks)

### Technical Hygiene (6 Checks)
1. **HTTPS / SSL** serving & redirect behavior
2. **`Strict-Transport-Security` (HSTS)** header
3. **`X-Frame-Options` / `Content-Security-Policy`** header
4. **Mobile `<meta name="viewport">`** tag
5. **`<meta name="description">`** tag
6. **Initial HTML Response Time** (`loadTimeMs`)

*(The local dashboard also optionally calls the public Google PageSpeed Insights mobile endpoint, transparently falling back to HTML heuristic estimates if rate-limited or unreachable.)*

### UI / Customer Attraction Score (`0–100`)
| Check | Weight | What It Evaluates |
|---|---:|---|
| **Hero Headline (`<h1>`)** | 20 pts | Single clear headline with readable length |
| **Above-the-Fold CTA** | 20 pts | Prominent action prompts (`Get Started`, `Contact`, `Book`, `Buy`, etc.) |
| **Modern Design Signals** | 20 pts | Inline `style=` count, deprecated HTML tags, table layouts, CSS & webfonts |
| **Image Quality & Accessibility** | 15 pts | Total `<img>` count, missing `alt`, and `loading="lazy"` on lower images |
| **Navigation Clarity** | 10 pts | Top-level `<nav>` / `<header>` link clutter (flags `> 7–8` links) |
| **Trust & Social Signals** | 15 pts | `og:title`, `og:image`, favicon, and structured `<footer>` |

Grades: **`Good`** (`80–100`) · **`Needs Polish`** (`55–79`) · **`Outdated`** (`0–54`)

---

## Tech Stack

- **Local Backend:** Node.js 18+ built-in `http`, `dns`, `net`, `fs`, and `fetch` (**zero npm dependencies**)
- **Frontend Dashboard:** Semantic HTML5, vanilla JavaScript (safe DOM construction — no `innerHTML`), and responsive light-mode **Neo-Brutalist Sky Blue** CSS
- **Automation & Orchestration:** **n8n Cloud** (`n8n/sitecheck-agent-workflow.json`)
- **Discovery Sources:** Free public OpenStreetMap **Nominatim** & **Overpass API** (`overpass-api.de` + `overpass.kumi.systems` mirror fallback)
- **State & Dedup:** n8n **Data Table** (`sitecheckOutreachLog`) + browser `localStorage` history
- **Outreach Delivery:** n8n **Gmail** node (OAuth2, Draft mode by default)

---

## Safety & Legal Guardrails

- **Passive, public-facing checks only** — no active scanning, SQL/XSS probing, form submissions, or login/paywall bypasses.
- **`robots.txt` respected first** — parses User-agent groups and immediately skips any site with `Disallow: /` for `*` (or `SafePublicSiteAuditor`), or when `robots.txt` cannot be safely retrieved.
- **Strict request budget** — one `GET` request per target homepage with clear User-Agent (`SafePublicSiteAuditor/1.0 (+passive-design-check)`), `10s` timeout, response size caps, and a **2-second pause** between sites in batch/discovery runs.
- **SSRF protection** — local backend validates URLs and resolves DNS to block `localhost`, `.local`, `.internal`, loopback, private, and link-local IP ranges.
- **Zero personal PII scraping** — never extracts personal names, personal email addresses, or phone numbers. Automated outreach uses only generic role-based business addresses (`info@`, `contact@`, `hello@`, `sales@`, `support@`, `admin@`).
- **Human-in-the-loop outreach** — defaults to **Gmail Drafts** (hard-capped at `5/day`) and logs drafted domains in `sitecheckOutreachLog` so no business is contacted twice.
- **Strict CSP & CSV safety** — serves a tight `Content-Security-Policy` header and neutralizes CSV formula injection on export.

---

## Setup Instructions

### 1. Run the Local Dashboard

Requires **Node.js 18+** (no `npm install` needed).

```bash
cd safe-site-auditor
npm start
```

> **Windows / corporate certificate note:** If outbound HTTPS fails with `UNABLE_TO_VERIFY_LEAF_SIGNATURE` on Node.js 22.15+, run with your OS certificate store enabled (keeps full TLS verification on):
> ```bash
> npm run start:system-ca
> ```

Open **http://127.0.0.1:3000** in your browser.

- **Single URL Audit** runs directly on your local server (`POST /api/audit`).
- **Auto-Find Leads (`n8n`)** and **Batch Audit (`n8n`)** call your n8n Production Webhook URL configured in `public/app.js` (`N8N_WEBHOOK_URL`) and allowlisted in `server.js`'s `Content-Security-Policy` `connect-src`.

### 2. Import the n8n Workflow

1. In your n8n instance, create a **Data Table** named **`sitecheckOutreachLog`** with columns:
   - `domain` (`string`)
   - `businessName` (`string`)
   - `businessEmail` (`string`)
   - `uiScore` (`number`)
   - `status` (`string`)
   *(n8n auto-manages `id`, `createdAt`, and `updatedAt`.)*
2. Import [`n8n/sitecheck-agent-workflow.json`](n8n/sitecheck-agent-workflow.json) into n8n.
3. Open **`Get Drafted Domains`** and **`Log Drafted Domain`** and select your `sitecheckOutreachLog` Data Table.
4. Open **`Create Gmail Draft`**, connect your own **Gmail OAuth2** (`gmailOAuth2`) credential, and update the signature name in **`Audit & Score Site`** if desired.
5. Verify the workflow timezone is set to **`Asia/Kolkata`** (or your local timezone) so **`Daily 9 AM IST Trigger`** fires at 9:00 AM local time.
6. Click **Publish**, then copy your Production Webhook URL (`POST .../webhook/sitecheck-agent`) into `public/app.js` and `server.js` (`connect-src`).

### Example Webhook Payloads

**Auto-Discovery Mode:**
```json
{ "niche": "gym", "city": "Mumbai", "limit": 5 }
```

**Manual Batch Mode:**
```json
{ "urls": ["https://example.com", "https://example.org"] }
```

*(Built-in synonym mapping expands common niches automatically: `gym`/`fitness`, `dental`/`dentist`, `cafe`/`coffee`, `clinic`/`doctor`, and `salon`/`spa`.)*

---

## Switching from Drafts to Auto-Send (Optional)

The exported workflow stays in **safe draft mode** by default. Once you've reviewed several drafts and feel comfortable automating delivery:
1. Open **`Create Gmail Draft`** in n8n.
2. Change **Resource** to `Message` and **Operation** to `Send`.
3. Keep **`Cap Daily Outreach (Max 5)`** set to **`3`–`5`** emails/day to respect deliverability and avoid spam behavior.

---

## Project Structure

```text
safe-site-auditor/
├── server.js                          # Zero-dependency Node.js backend + guardrails
├── package.json                       # Scripts (start, start:system-ca)
├── public/
│   ├── index.html                     # Accessible 3-tab Neo-Brutalist dashboard
│   ├── styles.css                     # Light-mode Sky Blue Neo-Brutalist stylesheet
│   └── app.js                         # Single audit, n8n agent calls, CSV export & history
├── n8n/
│   └── sitecheck-agent-workflow.json  # Sanitized importable n8n workflow backup
├── .gitignore
└── README.md
```

---

## License

MIT
