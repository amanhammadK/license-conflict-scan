"""Module execution entrypoint for ``python -m license_conflict_scan``."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
