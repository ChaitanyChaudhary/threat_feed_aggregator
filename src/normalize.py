"""Shared cleaning helpers used by all parsers."""
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit


def refang(value: str) -> str:
    """hxxp://evil[.]com -> http://evil.com"""
    return (
        value.strip()
        .replace("hxxp", "http")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":")
    )


def clean_ip(value: str):
    """Return a normalized public IP string or None if invalid/private/reserved."""
    try:
        ip = ipaddress.ip_address(refang(value))
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def to_iso(ts):
    """Convert common feed timestamps to ISO 8601 UTC. Returns None if unparseable."""
    if not ts:
        return None
    ts = ts.strip()
    if ts.endswith(" UTC"):  # URLhaus style: "2024-05-01 10:00:00 UTC"
        ts = ts[:-4]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return (
                datetime.strptime(ts, fmt)
                .replace(tzinfo=timezone.utc)
                .isoformat()
            )
        except ValueError:
            continue
    return None


def clean_url(value: str):
    """Refang, validate scheme/host, lowercase scheme + host. Path/query stay
    case-sensitive. Returns None if it doesn't look like a real URL."""
    try:
        parts = urlsplit(refang(value))
        host = parts.hostname  # urlsplit already lowercases this
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https", "ftp") or not host:
        return None
    netloc = f"[{host}]" if ":" in host else host  # IPv6 literal
    if port:
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
