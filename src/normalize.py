"""Shared cleaning helpers used by all parsers."""
import ipaddress
import re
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


# ws/wss: WebSocket C2 channels do appear as URL IOCs (e.g. ThreatFox)
URL_SCHEMES = ("http", "https", "ftp", "ws", "wss")


def clean_url(value: str):
    """Refang, validate scheme/host, lowercase scheme + host. Path/query stay
    case-sensitive. Returns None if it doesn't look like a real URL."""
    try:
        parts = urlsplit(refang(value))
        host = parts.hostname  # urlsplit already lowercases this
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in URL_SCHEMES or not host:
        return None
    netloc = f"[{host}]" if ":" in host else host  # IPv6 literal
    if port:
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_DOMAIN_RE = re.compile(rf"^(?:{_LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{1,59}})$")


def clean_domain(value: str):
    """Refang, lowercase, strip trailing dot, validate. Returns None if invalid
    (this also rejects bare IPs, since a TLD can't be all digits)."""
    v = refang(value).strip().lower().rstrip(".")
    if len(v) > 253 or not _DOMAIN_RE.match(v):
        return None
    return v


_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}


def clean_hash(value: str):
    """Return (algorithm, lowercase_hash) for a valid MD5/SHA1/SHA256, else None."""
    v = value.strip().lower()
    algo = _HASH_LENGTHS.get(len(v))
    if algo and re.fullmatch(r"[0-9a-f]+", v):
        return algo, v
    return None


def clean_cidr(value: str):
    """Normalize a network range ('1.2.3.0/24'). Returns the canonical string or None
    if invalid, private/reserved or implausibly broad (a bad line must never
    become a range covering half the internet)."""
    try:
        net = ipaddress.ip_network(refang(value), strict=False)
    except ValueError:
        return None
    min_prefix = 8 if net.version == 4 else 16
    if net.prefixlen < min_prefix or not net.is_global:
        return None
    return str(net)


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def clean_cve(value: str):
    """Normalize a CVE id to upper case ('cve-2024-1234' -> 'CVE-2024-1234'); None if malformed."""
    v = (value or "").strip().upper()
    return v if _CVE_RE.fullmatch(v) else None
