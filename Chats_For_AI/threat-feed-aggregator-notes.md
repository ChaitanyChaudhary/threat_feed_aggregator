# Threat Feed Aggregator: Project Notes

Notes from my guidance chat on Project 2 of my Threat Intelligence roadmap.

## Background

- **Me:** B.Tech CSE (Cybersecurity), 6th semester
- **Goal:** Threat Intelligence (T.I.) career, building Python + OSINT skills through projects
- **Project 1 (done):** URL reputation checker (VirusTotal + AbuseIPDB APIs)
- **Project 2 (in progress):** Threat feed aggregator: pull 5–10 OSINT feeds, normalize, store as JSON/CSV

---

## Normalized schema

Every feed's parser maps into this shape:

| Field | Meaning |
|---|---|
| `indicator` | The IOC (IP, URL, domain, hash) |
| `type` | `ip` / `domain` / `url` / `hash` |
| `source` | Feed name (parsers emit one) |
| `threat_type` | e.g. `botnet_c2`, `malware_download` |
| `malware_family` | e.g. Emotet, Dridex |
| `first_seen` / `last_seen` | ISO 8601, UTC |
| `confidence` | 0–100 |
| `tags` | List of labels |
| `fetched_at` | When this run pulled it |

**Final output (after dedup)** has one row per `(type, indicator)`, with `source` replaced by `sources` (list) plus `source_count`.

---

## Project structure

```
threat-feed-aggregator/
├── config/feeds.yaml      # feed name, URL, parser, auth_env, enabled
├── src/
│   ├── main.py            # orchestrates: fetch → parse → merge → save
│   ├── fetch.py           # requests with timeout + retries + custom headers
│   ├── models.py          # FIELDS, MERGED_FIELDS, make_indicator()
│   ├── normalize.py       # refang, clean_ip, clean_url, to_iso
│   ├── dedupe.py          # merge() on (type, indicator)
│   ├── storage.py         # JSON + CSV export
│   └── parsers/
│       ├── __init__.py    # PARSERS registry
│       ├── feodo.py       # Feodo Tracker (IPs, JSON)
│       └── urlhaus.py     # URLhaus (URLs, JSON, needs Auth-Key)
├── tests/                 # sample data + tests for each parser and dedupe
├── data/raw/              # raw feed responses (for debugging)
├── data/output/           # indicators.json / indicators.csv
├── .env.example, .gitignore, requirements.txt, README.md
```

**Run it**

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m src.main
```

**Add a feed**
1. Write `src/parsers/<feed>.py` with `parse(raw, fetched_at) -> list[dict]`
2. Register it in `src/parsers/__init__.py`
3. Add an entry to `config/feeds.yaml`

---

## Build log

### Step 1: Starter project + Feodo Tracker parser
- Endpoint: `https://feodotracker.abuse.ch/downloads/ipblocklist.json`
- Drops invalid, private and reserved IPs (`ipaddress.is_global`)
- Timestamps converted to ISO 8601 UTC
- Each feed runs in its own `try/except` so one failure doesn't stop the run
- Raw responses saved to `data/raw/` for debugging

### Step 2: URLhaus parser
- Endpoint: `https://urlhaus-api.abuse.ch/v1/urls/recent/`
- Needs the abuse.ch key: add `auth_env: ABUSECH_AUTH_KEY` in `feeds.yaml`; `main.py` reads it from `.env` and sends it as the `Auth-Key` header. If the key is missing, that feed is skipped with a warning.
- New `clean_url()`: refang, lowercase scheme + host, keep path/query case, reject non-http/https/ftp schemes
- `to_iso()` now handles URLhaus's `"... UTC"` timestamps
- URLhaus has no "last seen online" field, so `last_seen` is `None`; online/offline goes into `tags` and the confidence placeholder
- If the API returns something other than `query_status: ok`, the parser logs it and returns `[]`
- **To verify on the first live run:** check `data/raw/urlhaus.txt` against the parser's assumptions. If the log says `unknown_auth_key`, check `.env` for quotes or trailing spaces.

### Step 3: Dedup + merge (`dedupe.py`)
- Key: `(type, indicator)`, so the same string as a domain and a URL stays separate
- `first_seen` = earliest across feeds, `last_seen` = latest
- `tags` = union; `malware_family` / `threat_type` = most common non-empty value
- **Confidence** = best single-feed score + 10 per extra independent feed, capped at 100. Duplicates within the same feed earn no bonus.
- Run log prints: `N raw -> M unique indicators (K seen in 2+ feeds)`
- Tested with synthetic overlaps; real overlap appears once more IP feeds are added

---

## Feed list (verify URLs and terms before use)

**IPs:** Blocklist.de, CINS Army, Emerging Threats compromised IPs, Spamhaus DROP (CIDR ranges, non-commercial licence), FireHOL lists, DShield / SANS ISC, Tor exit nodes (context only, not malicious by itself)

**URLs / domains / phishing:** OpenPhish community feed, PhishTank (needs an API key), Maltrail

**Hashes / mixed:** MalwareBazaar (hashes), ThreatFox (IP, domain, URL, hash), AlienVault OTX (free key, nested JSON)

**Vulnerabilities:** CISA KEV (needs a new `cve` type)

**Finding more:** the `Open-Source-Threat-Intel-Feeds` GitHub repo catalogues 100+ feeds by category.

**Suggested 10:** Feodo ✅, URLhaus ✅, Blocklist.de, CINS Army, Emerging Threats, ThreatFox, MalwareBazaar, OpenPhish, Spamhaus DROP, OTX

---

## Cautions

- **Independence:** aggregator feeds like FireHOL repackage other feeds. Tag them so they don't add a fake "2 sources" confidence bonus.
- **Terms and rate limits:** check licence, attribution and polling limits for each feed, especially before a scheduled job on public GitHub.
- **Quality varies:** broad blocklists give more false positives than abuse.ch feeds. A per-feed weight would replace the flat confidence placeholders.
- **Secrets:** keep API keys in `.env` only (already in `.gitignore`). Never commit them or log them.

---

## Next steps

1. Add plain-text IP parsers (Blocklist.de, CINS Army, Emerging Threats) to see real multi-source merges
2. Add ThreatFox and MalwareBazaar to cover all IOC types
3. Cross-type correlation: extract the host from each URL and emit it as a domain/IP indicator
4. Per-feed confidence weights in `feeds.yaml`
5. Move storage to SQLite so `last_seen` accumulates across runs
6. Schedule daily runs (cron or GitHub Action)
7. Feed aggregated IPs/URLs into the URL reputation checker for enrichment
8. Polish the README with an architecture diagram and sample output
