from src.parsers import feodo, ip_list, urlhaus

# Config's "parser:" value maps to a function here.
PARSERS = {
    "feodo": feodo.parse,
    "urlhaus": urlhaus.parse,
    "ip_list": ip_list.parse,
}
