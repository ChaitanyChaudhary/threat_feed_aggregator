from src.parsers import feodo

# Config's "parser:" value maps to a function here.
PARSERS = {
    "feodo": feodo.parse,
}
