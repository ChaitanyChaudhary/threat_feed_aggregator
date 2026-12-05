from src.parsers import feodo, urlhaus

# Config's "parser:" value maps to a function here.
PARSERS = {
    "feodo": feodo.parse,
    "urlhaus": urlhaus.parse,
}
