"""Module execution entrypoint for ``python -m shielded_intent_agent``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
