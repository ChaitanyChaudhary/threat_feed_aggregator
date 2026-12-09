from src.logutil import preview


def test_preview():
    assert preview(["a", "b"]) == "'a', 'b'"
    assert preview(["a"], total=4) == "'a' (+3 more)"
    assert "\\x00" in preview(["bad\x00value"]) and "\n" not in preview(["x\ny"])   # control chars escaped
    assert "\\u0436" in preview(["\u0436"])                                        # non-ASCII escaped, console-safe
    long = preview(["x" * 500], width=40)
    assert len(long) == 40 and long.endswith("...")
