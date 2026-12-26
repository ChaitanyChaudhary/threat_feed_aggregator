# Threat Feed Aggregator

[![tests](https://github.com/ChaitanyChaudhary/threat_feed_aggregator.git/actions/workflows/tests.yml/badge.svg)](https://github.com/ChaitanyChaudhary/threat_feed_aggregator/actions/runs/52018173164/workflow)


A small Python tool that pulls indicators of compromise (IOCs) from public OSINT threat feeds, cleans and normalizes them into one schema, remembers them across runs in SQLite, scores them and exports JSON/CSV.

Built as a learning project for the threat-intelligence field. Everything here is **advisory data, not a verdict**:
see [Limitations](#limitations-and-responsible-use).

## What it does

- Pulls **16 feed endpoints** from 11 sources covering IPs, URLs, domains, file hashes, network ranges and exploited CVEs.
- **Normalizes** everything into one schema (refangs `hxxp://`, validates IPs, lowercases hosts and hashes, drops private/reserved addresses).
- **Deduplicates and merges** by `(type, indicator)`: one row per indicator listing every source that reported it.
- **Remembers history** in SQLite: `first_seen`/`last_seen` accumulate across runs, stale indicators age out per feed.
- **Scores confidence** from each feed's own score, a per-source reliability weight and how many independent feeds agree.
- **Correlates across types**: URL hosts become domain/IP indicators; IPs inside a listed network range (Spamhaus DROP) are flagged.
- **Respects the feeds**: per-feed fetch intervals, a local cache, retries with backoff and a fallback to older data when a feed is down.

## Architecture

```mermaid
flowchart LR
    CFG[config/feeds.yaml] --> FEED
    subgraph FEED [for each feed]
        direction TB
        CACHE{cache fresh?} -- yes --> RAW[(data/raw copy)]
        CACHE -- no --> HTTP[fetch.py<br/>GET / POST, retries]
        HTTP --> RAW
        RAW --> PARSE[parsers/*<br/>normalized records]
    end
    FEED --> DB[(SQLite<br/>data/threat_intel.db)]
    DB --> ACTIVE[active sightings<br/>not yet expired]
    ACTIVE --> CORR[correlate.py<br/>URL host to domain / IP]
    CORR --> MERGE[source weights<br/>+ merge + confidence]
    MERGE --> RANGES[ranges.py<br/>IP inside listed CIDR]
    RANGES --> OUT[data/output<br/>indicators.json / .csv]
```

| Module | Role |
|---|---|
| `src/main.py` | Orchestrates a run; command-line options |
| `src/fetch.py` | HTTP GET (including paginated APIs), JSON POST and form POST with timeouts and retries |
| `src/cache.py` | Saves each feed's last good response and its fetch time |
| `src/parsers/` | One parser per feed *type*: `feodo`, `urlhaus`, `threatfox`, `malwarebazaar`, `spamhaus_drop`, `otx`, `cisa_kev`, plus generic `ip_list` and `url_list` driven purely by config |
| `src/normalize.py` | `clean_ip`, `clean_url`, `clean_domain`, `clean_hash`, `clean_cidr`, `clean_cve`, `refang`, `to_iso` |
| `src/models.py` | The record schemas |
| `src/correlate.py` | Derives domain/IP indicators from URL hosts |
| `src/db.py` | SQLite store: sightings, expiry, pruning |
| `src/dedupe.py` | Merges sightings of the same indicator and computes confidence |
| `src/ranges.py` | Flags IPs that fall inside a listed network range |
| `src/storage.py` | JSON and CSV export |

## How a run works

1. **Fetch or reuse.** If a feed was fetched more recently than its `min_interval_hours`, the saved copy is reused. Otherwise it is downloaded. A response that fails to parse never replaces the good cached copy; it is saved as `data/raw/<feed>.failed.txt`. If a download fails, a copy up to `max_stale_hours` old is used instead.
2. **Parse and normalize** into records with the schema below. Cached data keeps the time it was really fetched, so old data never looks fresh.
3. **Store.** Each `(type, indicator, source)` is upserted into SQLite. Dates only move outward (`first_seen` earliest, `last_seen` latest); descriptive fields follow the newest observation.
4. **Build the output.** Sightings whose source last listed them within its `expire_after_days` are active. From the active URL indicators the tool derives their hosts as domain or IP indicators at reduced confidence, tagged `derived:url-host`. Source weights are applied, everything is merged across sources and scored, IPs inside listed ranges are tagged and the result is written to JSON and CSV.

Derived host indicators are recomputed on every run and never stored, so a change to the skip rules takes effect immediately and expired URLs take their derived hosts with them. Two kinds of shared platform are handled: path-based or provider domains (GitHub, Google, URL shorteners, IP-lookup services) are skipped entirely, while tenant platforms (Weebly, GitBook, CloudFront, ...) keep their tenant subdomains (`evil.weebly.com`) but not the platform's own host.

### Confidence model

All scores are heuristics (0-100), not probabilities.

1. Each feed supplies a base score (ThreatFox gives its own; other feeds use a per-feed placeholder set in the parser or in `params`).
2. The **source weight** from `source_weights` multiplies it (1.0 = unchanged).
3. The indicator's score is the **best** single-source score **+10 for each additional independent source**, capped at 100. Several lists from the same source (e.g. Blocklist.de's five lists) count once and so do sources you declare in `independence_groups` (feeds that clearly draw on the same data).
4. **Derived host indicators** use the URL's score x `confidence_factor` (default 0.5), because a bad URL does not prove the whole host is bad.
5. An IP **inside a listed range** gets +5 per range-listing source that has not already listed that IP directly (`RANGE_BONUS` in `src/ranges.py`).

## Output schema

One row per `(type, indicator)`, sorted by confidence, then number of sources, then most recently seen.

| Field | Meaning |
|---|---|
| `indicator` | The IOC: IP, URL, domain, file hash, CIDR range or CVE id |
| `type` | `ip`, `url`, `domain`, `hash`, `cidr`, `cve` |
| `sources` / `source_count` | Which feeds listed it, and how many |
| `threat_type` | e.g. `botnet_cc`, `phishing`, `malicious_netblock` |
| `malware_family` | When a feed provides one |
| `first_seen` / `last_seen` | The feed's own dates when given, otherwise the times this tool observed it (UTC, ISO 8601) |
| `confidence` | 0-100, see above |
| `tags` | Feed labels plus `in-range:<cidr>`, `derived:url-host`, ... |
| `fetched_at` | When the newest supporting data was fetched |

Illustrative JSON row (made-up values):

```json
{
  "indicator": "198.51.100.23",
  "type": "ip",
  "sources": ["blocklist.de", "feodotracker", "urlhaus"],
  "source_count": 3,
  "threat_type": "botnet_cc",
  "malware_family": "Emotet",
  "first_seen": "2026-05-01T10:00:00+00:00",
  "last_seen": "2026-05-20T00:00:00+00:00",
  "confidence": 100,
  "tags": ["category:ssh", "derived:url-host", "in-range:198.51.100.0/24"],
  "fetched_at": "2026-05-20T12:00:00+00:00"
}
```

## Setup

Requires Python 3.10 or newer.

```bash
python -m venv .venv && source .venv/bin/activate     # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env        # Windows: copy .env.example .env   (then put your API keys in it)
python -m src.main
```

The abuse.ch feeds (URLhaus, ThreatFox, MalwareBazaar) need a free Auth-Key from the abuse.ch Authentication Portal.
AlienVault OTX needs a free API key in `OTX_API_KEY`, and it only returns pulses your account is **subscribed** to, so subscribe to a few reputable authors or groups on the OTX website first.
Feeds whose key is missing are skipped with a warning; everything else still runs. **Never commit `.env`.**

| Command | Effect |
|---|---|
| `python -m src.main` | Normal run; feeds inside their fetch interval use the cache |
| `python -m src.main --force` | Ignore the cache and fetch every feed now |
| `python -m src.main --prune-days 180` | Also delete database history not observed for 180 days |
| `python -m tests.run_all` | Run the test suite (no extra packages needed) |

Outputs: `data/output/indicators.json` and `.csv`, the database `data/threat_intel.db`, and cached raw responses in `data/raw/`. All of `data/` is git-ignored.

Query the database directly, for example IPs listed by three or more sources:

```bash
sqlite3 data/threat_intel.db "select indicator, count(*) from sightings where type='ip' group by indicator having count(*) >= 3"
```

## Configuration (`config/feeds.yaml`)

| Key | Meaning |
|---|---|
| `defaults.min_interval_hours` | Minimum time between real fetches of one feed (default 1) |
| `defaults.max_stale_hours` | How old a saved copy may be when a fetch fails (default 72) |
| `defaults.expire_after_days` | How long an indicator stays active after a feed last listed it (default 30) |
| `source_weights` | Reliability multiplier per source name (unlisted = 1.0) |
| `independence_groups` | Lists of source names that are not independent of each other; each group counts as one source for the +10 confidence bonus |
| `correlation.url_hosts` / `confidence_factor` | Switch URL-host correlation off, and how much weaker derived confidence is (default 0.5) |
| `correlation.extra_ignore_domains` | Extra domains to skip entirely, including everything under them |
| `correlation.extra_tenant_platforms` | Extra platforms where only the platform's own host is skipped, not tenant subdomains |
| `feeds[].name`, `url`, `parser` | Required for every feed |
| `feeds[].params` | Passed to the parser (`source`, `threat_type`, `tags`, `confidence`, ...) |
| `feeds[].auth_env` | Environment variable holding the feed's `Auth-Key` |
| `feeds[].body` / `form` | JSON or form-encoded POST body |
| `feeds[].auth_header` | Header name for the key (default `Auth-Key`; OTX uses `X-OTX-API-KEY`) |
| `feeds[].query` / `since_days` / `paginate` | For paged JSON APIs: query parameters, "only items modified in the last N days" and `max_pages` |
| `feeds[].min_interval_hours` / `expire_after_days` | Per-feed overrides. If several feeds list the same indicator, the longest expiry among them applies |
| `feeds[].enabled` | `false` to switch a feed off |

**Adding a plain IP or URL list needs no code**: add a `feeds` entry with `parser: ip_list` or `url_list` and a `params.source` name.
For a new format, write `src/parsers/<name>.py` with `parse(raw, fetched_at, **params) -> list[dict]`, register it in `src/parsers/__init__.py`, and add the feed entry.

## Data sources and credits

This tool only *consumes* public feeds; **all data belongs to its providers**. Please follow each provider's terms,
credit them where required, and check the current terms before using this for anything beyond personal learning.
The `data/` folder is git-ignored so downloaded data is not republished by accident.

| Source | Provides | Notes |
|---|---|---|
| [abuse.ch](https://abuse.ch/) [Feodo Tracker](https://feodotracker.abuse.ch/) | Botnet C2 IPs | CC0 under abuse.ch's terms |
| abuse.ch [URLhaus](https://urlhaus.abuse.ch/) | Malware URLs | Free under fair use; commercial use has conditions |
| abuse.ch [ThreatFox](https://threatfox.abuse.ch/) | IPs, domains, URLs, hashes | Free under fair use; commercial use has conditions |
| abuse.ch [MalwareBazaar](https://bazaar.abuse.ch/) | Malware sample hashes | Free under fair use; commercial use has conditions |
| [Blocklist.de](https://www.blocklist.de/en/export.html) | Attacking IPs (ssh, mail, apache, web-login brute force, repeat offenders) | Free, voluntary service; IPs are crowd-reported and age out after about 48 hours |
| [CINS Army](https://cinsarmy.com/) (Sentinel IPS) | Poor-reputation IPs | Free list; see their site for terms |
| [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt) (Proofpoint) | Compromised IPs | Sourced from a third party; check the Emerging Threats licensing notes |
| [OpenPhish](https://openphish.com/phishing_feeds.html) community feed | Phishing URLs | **Non-commercial use only**; also on [GitHub](https://github.com/openphish/public_feed) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVEs known to be exploited in the wild | Free, no key; published by the US Cybersecurity and Infrastructure Security Agency |
| [AlienVault OTX](https://otx.alienvault.com/) (LevelBlue) | Community pulses: IPs, domains, URLs, hashes | Free account and API key; see the [OTX terms](https://otx.alienvault.com/terms/). Community-submitted and unvetted |
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | Hijacked / criminal network ranges | Free; **credit The Spamhaus Project** and keep the date and copyright text with the data |

- **abuse.ch:** see the [Terms of Use](https://abuse.ch/terms-of-use/). abuse.ch is operated by abuse.ch AG with Spamhaus Technology as primary licensee. Under those terms, commercial use of URLhaus, ThreatFox and MalwareBazaar has conditions (for example contributing data); this project is non-commercial.
- **Spamhaus:** this tool contains Spamhaus DROP data, credit: The Spamhaus Project (https://www.spamhaus.org/drop/). The exact date and copyright line from the file is kept in `data/raw/spamhaus_drop_*.txt` and logged on every run. Spamhaus asks that DROP is not fetched more than once per hour; this tool defaults to once per 24 hours.
- **Rate limits:** the per-feed `min_interval_hours` exists to keep this tool polite. Do not lower it without reading the provider's rules.

## Limitations and responsible use

- **Advisory only.** A listing is a signal, not proof. Do not block or accuse anyone based on this output without review.
- **False positives exist.** Crowd-reported lists (Blocklist.de) can be poisoned; dynamic IPs get reused; derived host indicators can hit compromised legitimate sites. The shared-hosting skip list is a heuristic.
- **Scores are heuristics.** Confidence values and source weights are starting estimates, not measured accuracy.
- **Not independent.** Some feeds source data from others, so "seen in 2+ feeds" is weaker than it looks. Weights help; they do not remove this.
- **Community data.** OTX pulses are submitted by anyone and are unvetted; they get a low base confidence and a 0.6 weight, and only IP, domain, URL, hash and CVE indicators are used.
- **Windowed feeds.** URLhaus, ThreatFox and MalwareBazaar queries return only recent data, so coverage depends on how often the tool runs.
- **Local time and clocks.** All timestamps are UTC.

## License

MIT, see [LICENSE](LICENSE). The licence covers this code only. The feed data belongs to its providers (see
[Data sources and credits](#data-sources-and-credits)), which is why `data/` is git-ignored.
