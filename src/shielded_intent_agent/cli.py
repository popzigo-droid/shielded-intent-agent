"""Offline CLI entrypoint for ShieldedIntentAgent."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from .solver import (
    IntentVerifier,
    ShieldedIntentSolver,
    build_llm_readable_explanation,
    export_near_oneclick_quote_payload,
)


def _default_demo_intent() -> dict:
    return {
        "intent_id": "demo-bnb-privacy-001",
        "originAsset": "nep141:usdt.tether-token.near",
        "destinationAsset": "bsc:0x55d398326f99059ff775485246999027b3197955",
        "amount": "100000000",
        "max_slippage_bps": 100,
        "refundAddress": "alice-refund.near",
        "recipientAddress": "0x000000000000000000000000000000000000dEaD",
        "depositType": "CONFIDENTIAL_INTENTS",
        "deadline": "2027-01-15T23:59:00Z",
        # Deliberate PII metadata stripped before quoting/committing:
        "ip_address": "203.0.113.42",
        "user_agent": "DemoAgent/1.0",
        "timestamp": "2027-01-10T12:03:47Z",
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="shielded-intent-agent",
        description="Offline privacy-preserving unsigned intent broker simulator (stdlib only).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    demo_cmd = sub.add_parser("demo", help="Run a full offline bid->quote->commit->settle simulation.")
    demo_cmd.add_argument("--input", type=Path, default=None, help="Optional JSON intent input file.")
    demo_cmd.add_argument("--out", type=Path, default=None, help="Optional path to write JSON proof bundle.")

    args = parser.parse_args(argv)
    if args.command == "demo":
        intent = json.loads(args.input.read_text(encoding="utf-8")) if args.input else _default_demo_intent()
        solver = ShieldedIntentSolver()
        bundle = solver.run_lifecycle(intent)
        verification = IntentVerifier.verify_bundle(bundle)
        output = {
            "verification": verification,
            "explanation": build_llm_readable_explanation(bundle),
            "near_oneclick_quote_preview": export_near_oneclick_quote_payload(bundle.bid.normalized_intent),
            "bundle": bundle.to_dict(),
        }
        rendered = json.dumps(output, indent=2, sort_keys=True)
        if args.out:
            args.out.write_text(rendered, encoding="utf-8")
        print(rendered)
        return 0 if verification["all_passed"] else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
