# Threat feed aggregator
- Pull data from 5–10 OSINT feeds
- Normalize
- Store in JSON/CSV

Pulls IOCs from OSINT feeds, normalizes them into one schema, saves JSON/CSV.

## Run
    python -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    python -m src.main

## Add a feed
1. Create `src/parsers/<feed>.py` with `parse(raw, fetched_at) -> list[dict]`
2. Register it in `src/parsers/__init__.py`
3. Add an entry in `config/feeds.yaml`


# Set 5–10 feeds:

- Feodo Tracker (done)
- URLhaus (done)
- Blocklist.de (done)
- CINS Army (done)
- Emerging Threats compromised IPs (done)
- ThreatFox (done)
- MalwareBazaar (done)
- OpenPhish (done)
- Spamhaus DROP (done)
- Alien Vault OTX (last, since it's the hardest)
