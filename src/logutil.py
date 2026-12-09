"""Helpers for readable, safe log lines."""


def preview(items, total=None, width=100) -> str:
    """Compact preview of skipped values for a log line.

    items: the first few values (already collected by the caller)
    total: how many were skipped in all, to show "(+N more)"
    ascii() escapes control and non-ASCII characters, so a hostile or odd value from a feed
    can't mangle the log or crash a console with a limited encoding; long values are cut."""
    shown = []
    for item in items:
        text = ascii(item)
        shown.append(text if len(text) <= width else text[: width - 3] + "...")
    more = (total or len(items)) - len(items)
    return ", ".join(shown) + (f" (+{more} more)" if more > 0 else "")
