"""Cross-type correlation: turn URL indicators into HOST indicators.

A URL like http://45.33.32.156/a.exe also tells us something about its host:
  * IP host     -> an `ip` indicator, so it can merge with IP feeds (and be range-checked)
  * domain host -> a `domain` indicator

Derived indicators are WEAKER evidence than a direct listing (the URL is bad, the
whole host may not be), so:
  * confidence = the URL's confidence x confidence_factor (default 0.5)
  * they are tagged "derived:url-host"
  * hosts on big shared platforms (github.com, cloudfront.net, ...) are skipped,
    because blocking those would be wrong. The list is a heuristic: extend it via
    `correlation.extra_ignore_domains` in config/feeds.yaml.
  * if the SAME source already lists that host directly, the direct record wins.
The source name stays the original feed's, so a host listed by two different
feeds (one as a URL host, one directly) still counts as two sources.
"""
from datetime import datetime
from urllib.parse import urlsplit

from src.models import make_indicator
from src.normalize import clean_domain, clean_ip

DERIVED_TAG = "derived:url-host"

DEFAULT_IGNORE_DOMAINS = frozenset({
    # code / file hosting
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "gitlab.io", "bitbucket.org",
    "sourceforge.net", "dropbox.com", "dropboxusercontent.com", "box.com", "mega.nz", "mediafire.com",
    "wetransfer.com", "archive.org", "pastebin.com", "paste.ee", "hastebin.com",
    # big platforms and their CDNs
    "google.com", "googleapis.com", "googleusercontent.com", "googledrive.com", "gstatic.com",
    "microsoft.com", "live.com", "office.com", "outlook.com", "sharepoint.com", "windows.net",
    "azurewebsites.net", "azureedge.net", "amazonaws.com", "cloudfront.net", "cloudflare.com",
    "apple.com", "icloud.com", "adobe.com", "youtube.com", "youtu.be",
    # messaging / social
    "discord.com", "discordapp.com", "telegram.org", "t.me", "whatsapp.com", "facebook.com",
    "instagram.com", "twitter.com", "x.com",
    # free site / app hosting
    "wordpress.com", "blogspot.com", "wixsite.com", "weebly.com", "squarespace.com", "herokuapp.com",
    "netlify.app", "vercel.app", "firebaseapp.com", "web.app", "glitch.me", "repl.co", "workers.dev",
    "pages.dev", "r2.dev", "ngrok.io", "ngrok-free.app",
    # URL shorteners
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "cutt.ly", "is.gd",
})


def _is_ignored(host: str, ignore: frozenset) -> bool:
    return any(host == d or host.endswith("." + d) for d in ignore)


def _earliest(values):
    values = [v for v in values if v]
    return min(values, key=datetime.fromisoformat) if values else None


def _latest(values):
    values = [v for v in values if v]
    return max(values, key=datetime.fromisoformat) if values else None


def derive_host_indicators(records, *, confidence_factor=0.5, extra_ignore_domains=()) -> list[dict]:
    ignore = DEFAULT_IGNORE_DOMAINS | {d.strip().strip(".").lower() for d in extra_ignore_domains}
    direct = {(r["type"], r["indicator"], r["source"]) for r in records}
    groups: dict = {}
    for r in records:
        if r["type"] != "url":
            continue
        try:
            host = urlsplit(r["indicator"]).hostname
        except ValueError:
            continue
        if not host:
            continue
        ip = clean_ip(host)                      # public IPs only
        if ip:
            itype, indicator = "ip", ip
        else:
            domain = clean_domain(host)
            if not domain or _is_ignored(domain, ignore):
                continue
            itype, indicator = "domain", domain
        key = (itype, indicator, r["source"])
        if key in direct:                        # the same feed lists it directly: don't double-count
            continue
        groups.setdefault(key, []).append(r)

    out = []
    for (itype, indicator, source), urls in sorted(groups.items()):
        best = max((u["confidence"] or 0) for u in urls)
        out.append(make_indicator(
            indicator=indicator,
            type=itype,
            source=source,
            threat_type=next((u["threat_type"] for u in urls if u["threat_type"]), None),
            malware_family=next((u["malware_family"] for u in urls if u["malware_family"]), None),
            first_seen=_earliest(u["first_seen"] for u in urls),
            last_seen=_latest(u["last_seen"] for u in urls),
            confidence=max(0, min(100, round(best * confidence_factor))),
            tags=[DERIVED_TAG],
            fetched_at=_latest(u["fetched_at"] for u in urls),
        ))
    return out
