"""Cross-type correlation: turn URL indicators into HOST indicators.

A URL like http://45.33.32.156/a.exe also tells us something about its host:
  * IP host     -> an `ip` indicator, so it can merge with IP feeds (and be range-checked)
  * domain host -> a `domain` indicator

Derived indicators are WEAKER evidence than a direct listing (the URL is bad, the
whole host may not be), so:
  * confidence = the URL's confidence x confidence_factor (default 0.5)
  * they are tagged "derived:url-host"
  * if the SAME source already lists that host directly, the direct record wins
  * shared platforms need care and come in two kinds:
      NEVER_DERIVE   path-based or provider endpoints (github.com, google.com, httpbin.org,
                     URL shorteners, ...): the host says nothing about the attacker, so the
                     domain AND everything under it is skipped.
      TENANT         platforms where each customer gets its own subdomain (weebly.com,
                     gitbook.io, cloudfront.net, ...): "evil.weebly.com" IS meaningful, but
                     "weebly.com" itself is not, so only the platform's own host is skipped.
    Both lists are heuristics: extend them via `correlation.extra_ignore_domains` and
    `correlation.extra_tenant_platforms` in config/feeds.yaml.
The source name stays the original feed's, so a host listed by two different
feeds (one as a URL host, one directly) still counts as two sources.
"""
from datetime import datetime
from urllib.parse import urlsplit

from src.models import make_indicator
from src.normalize import clean_domain, clean_ip

DERIVED_TAG = "derived:url-host"

NEVER_DERIVE_DOMAINS = frozenset({
    # code / file hosting (the attacker is identified by the path, not the host)
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "sourceforge.net",
    "dropbox.com", "dropboxusercontent.com", "box.com", "mega.nz", "mediafire.com", "wetransfer.com",
    "archive.org", "pastebin.com", "paste.ee", "hastebin.com",
    # big platforms and provider endpoints
    "google.com", "googleapis.com", "googleusercontent.com", "googledrive.com", "gstatic.com",
    "microsoft.com", "live.com", "office.com", "outlook.com", "windows.net", "amazonaws.com",
    "cloudflare.com", "apple.com", "icloud.com", "adobe.com", "youtube.com", "youtu.be",
    # messaging / social
    "discord.com", "discordapp.com", "telegram.org", "t.me", "whatsapp.com", "facebook.com",
    "instagram.com", "twitter.com", "x.com",
    # URL shorteners
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "cutt.ly", "is.gd",
    # legitimate utility services that malware calls (e.g. to look up its own IP)
    "httpbin.org", "ipify.org", "ifconfig.me", "icanhazip.com", "ipinfo.io", "ip-api.com",
    "ipapi.co", "myexternalip.com", "wtfismyip.com", "ipecho.net",
    # public blockchain RPC endpoints (abused by malware, but legitimate shared infrastructure)
    "1rpc.io", "mevblocker.io",
    # shared file storage (one host serves many customers; the bucket is in the path)
    "backblazeb2.com",
    # more URL shorteners
    "spoo.me", "goo.su",
})

TENANT_PLATFORMS = frozenset({
    "wordpress.com", "blogspot.com", "wixsite.com", "weebly.com", "squarespace.com", "herokuapp.com",
    "netlify.app", "vercel.app", "firebaseapp.com", "web.app", "glitch.me", "repl.co", "workers.dev",
    "pages.dev", "r2.dev", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "github.io", "gitlab.io",
    "azurewebsites.net", "azureedge.net", "cloudfront.net", "sharepoint.com", "gitbook.io", "framer.app",
    "wasmer.app", "craftum.io", "square.site", "godaddysites.com", "mypinata.cloud", "cdn-website.com",
    "sslip.io", "nip.io", "bolt.host", "screenconnect.com", "edgeone.dev", "pastehtml.dev", "b-cdn.net",
    "weeblysite.com", "duckdns.org", "mybluehost.me",
})


def _under(host: str, domains) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _skip_host(host: str, never: frozenset, tenants: frozenset) -> bool:
    if _under(host, never):
        return True
    # a tenant platform's OWN host (the bare domain or www.) says nothing; a tenant's subdomain does
    return any(host == t or host == "www." + t for t in tenants)


def _earliest(values):
    values = [v for v in values if v]
    return min(values, key=datetime.fromisoformat) if values else None


def _latest(values):
    values = [v for v in values if v]
    return max(values, key=datetime.fromisoformat) if values else None


def derive_host_indicators(records, *, confidence_factor=0.5, extra_ignore_domains=(),
                           extra_tenant_platforms=()) -> list[dict]:
    clean = lambda items: {d.strip().strip(".").lower() for d in items}
    never = NEVER_DERIVE_DOMAINS | clean(extra_ignore_domains)
    tenants = TENANT_PLATFORMS | clean(extra_tenant_platforms)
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
            if not domain or _skip_host(domain, never, tenants):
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
