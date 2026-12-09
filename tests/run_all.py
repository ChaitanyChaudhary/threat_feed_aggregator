"""Run every test_* function without extra dependencies:  python -m tests.run_all
(The tests are plain assert functions, so pytest can run them too.)"""
import importlib
import pkgutil
import sys
import traceback
from pathlib import Path

import tests


def main() -> int:
    passed, failed = 0, []
    for mod in sorted(m.name for m in pkgutil.iter_modules([str(Path(tests.__file__).parent)] if getattr(tests, "__file__", None) else tests.__path__)):
        if not mod.startswith("test_"):
            continue
        module = importlib.import_module(f"tests.{mod}")
        for name in sorted(n for n in dir(module) if n.startswith("test_")):
            fn = getattr(module, name)
            if not callable(fn) or getattr(fn, "__module__", None) != module.__name__:
                continue  # skip functions imported from other test modules
            try:
                fn()
                passed += 1
            except Exception:
                failed.append(f"{mod}.{name}")
                traceback.print_exc()
    print(f"\n{passed} passed, {len(failed)} failed")
    for f in failed:
        print("  FAILED:", f)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
