# CyberNews — Top 05

A minimalist, uncluttered web app that curates the **top 5 high-value technical cybersecurity research articles** each day — focused on vulnerability research, exploit analysis, and malware deep-dives.

No ads, no infinite scroll, no sidebars, and no API keys required.

## Features

- **Strict Top 5 curation:** Zero-dependency Python heuristic engine ([scripts/curate.py](scripts/curate.py)) scores 17 primary research RSS/Atom feeds (Google Project Zero, PortSwigger Research, watchTowr Labs, Trail of Bits, The DFIR Report, Unit 42, Check Point Research, Securelist, Wiz Research, SANS ISC, Citizen Lab, and more).
- **Anti-clutter scoring:** Boosts primary research, CVE/RCE/memory-safety/reverse-engineering depth, and cross-source corroboration while penalizing webinars, press releases, listicles, and roundups. Enforces deduplication and source diversity.
- **Minimal editorial UI:** Single reading column with crisp serif headlines, short summaries, concise selection rationale, and outbound links.
- **Past editions archive:** Immutable daily snapshots stored in `data/editions/YYYY-MM-DD.json`.
- **Local reading list:** Bookmark articles privately in your browser (`localStorage`).
- **Dark & light modes:** Respects system preference with a one-click toggle.
- **Automated daily refresh:** GitHub Actions workflow ([.github/workflows/curate.yml](.github/workflows/curate.yml)) updates the edition every morning at 06:00 UTC (11:30 AM IST).

## Repository Layout

```text
├── index.html                    # Semantic HTML shell
├── styles.css                    # Minimalist editorial design system (light/dark)
├── app.js                        # Today's Five, Archive, Saved, Theme toggle
├── scripts/
│   └── curate.py                 # Zero-dependency RSS/Atom fetcher & scorer
├── data/
│   ├── latest.json               # Latest Top 5 edition
│   ├── index.json                # Archive manifest
│   └── editions/YYYY-MM-DD.json  # Immutable daily snapshots
└── .github/workflows/curate.yml  # Scheduled daily refresh
```

## Run Locally

```bash
# Optional: refresh today's Top 5 from live RSS feeds (requires outbound internet)
python3 scripts/curate.py

# Serve the static web app locally
python3 -m http.server 8000
```

Open `http://localhost:8000` in your browser.

## Deploy on GitHub Pages

1. Push this repository to GitHub.
2. Go to **Settings → Pages**.
3. Under **Build and deployment**, select **Deploy from a branch**, choose `main` and `/ (root)`, and click **Save**.
4. Go to **Settings → Actions → General** and ensure **Workflow permissions** allow **Read and write permissions** so the daily refresh workflow can commit new editions.