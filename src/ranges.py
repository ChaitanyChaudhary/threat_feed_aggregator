"""Flag single IPs that fall inside a listed network range (type "cidr").

Effects on a matching IP record:
  * adds a tag  in-range:<cidr>
  * adds RANGE_BONUS confidence for each range-listing source that has NOT
    already listed this IP directly (membership is weaker evidence than a
    direct listing, so the bonus is smaller than the +10 per extra feed)
  * does NOT change `sources` / `source_count`: that feed never listed the IP.
Set RANGE_BONUS = 0 to get tags only.

Lookup is exact and fast: for each prefix length present, mask the IP and do a
dict lookup, instead of testing every IP against every range.
"""
import ipaddress
from collections import defaultdict

from src.dedupe import sort_records

RANGE_BONUS = 5


class RangeIndex:
    def __init__(self, cidr_records):
        # version -> prefixlen -> network_int -> [(cidr, sources)]
        self._t = {4: defaultdict(lambda: defaultdict(list)), 6: defaultdict(lambda: defaultdict(list))}
        self.size = 0
        for r in cidr_records:
            net = ipaddress.ip_network(r["indicator"], strict=False)
            self._t[net.version][net.prefixlen][int(net.network_address)].append((str(net), r["sources"]))
            self.size += 1

    def lookup(self, ip_str: str) -> list[tuple[str, list[str]]]:
        ip = ipaddress.ip_address(ip_str)
        bits = ip.max_prefixlen
        hits = []
        for plen, table in self._t[ip.version].items():
            mask = ((1 << plen) - 1) << (bits - plen)
            hits.extend(table.get(int(ip) & mask, []))
        return sorted(hits)  # all matching ranges (they can overlap)


def annotate_ranges(merged: list[dict]) -> int:
    """Mutates `merged` in place. Returns how many IPs fell inside a listed range."""
    index = RangeIndex(r for r in merged if r["type"] == "cidr")
    if not index.size:
        return 0
    hits = 0
    for r in merged:
        if r["type"] != "ip":
            continue
        matches = index.lookup(r["indicator"])
        if not matches:
            continue
        hits += 1
        range_sources = {s for _, srcs in matches for s in srcs} - set(r["sources"])
        r["tags"] = sorted(set(r["tags"]) | {f"in-range:{cidr}" for cidr, _ in matches})
        r["confidence"] = min(100, r["confidence"] + RANGE_BONUS * len(range_sources))
    sort_records(merged)  # confidences changed
    return hits
