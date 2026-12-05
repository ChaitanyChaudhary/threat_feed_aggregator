"""Shared cleaning helpers used by all parsers."""
import ipaddress
from datetime import datetime, timezone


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
    """Return a normalized public IP string, or None if invalid/private/reserved."""
    try:
        ip = ipaddress.ip_address(refang(value))
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def to_iso(ts):
    """Convert common feed timestamps to ISO 8601 UTC. Returns None if unparseable."""
    if not ts:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return (
                datetime.strptime(ts.strip(), fmt)
                .replace(tzinfo=timezone.utc)
                .isoformat()
            )
        except ValueError:
            continue
    return None
