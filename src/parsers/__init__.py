from src.parsers import cisa_kev, feodo, ip_list, malwarebazaar, otx, spamhaus_drop, threatfox, url_list, urlhaus

# Config's "parser:" value maps to a function here.
PARSERS = {
    "feodo": feodo.parse,
    "urlhaus": urlhaus.parse,
    "ip_list": ip_list.parse,
    "url_list": url_list.parse,
    "threatfox": threatfox.parse,
    "malwarebazaar": malwarebazaar.parse,
    "spamhaus_drop": spamhaus_drop.parse,
    "otx": otx.parse,
    "cisa_kev": cisa_kev.parse,
}
