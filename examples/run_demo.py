"""Standalone offline demonstration script for ShieldedIntentAgent."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from shielded_intent_agent.cli import main  # noqa: E402

if __name__ == "__main__":
    sample = Path(__file__).resolve().parent / "sample_intent_request.json"
    raise SystemExit(main(["demo", "--input", str(sample)]))
