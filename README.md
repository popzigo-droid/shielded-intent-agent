# ShieldedIntentAgent

Privacy-preserving, **unsigned-only** AI agent intent broker for offline confidential cross-chain payment simulations — built with zero external runtime dependencies (Python stdlib only) and MIT licensed.

Designed for the **BNB Chain Privacy Hackathon** (HackQuest, $65,000 base pool, deadline January 15, 2027 23:59 UTC), aligning with:
- **NEAR Intents ($10,000 — Confidential Intents)** — unsigned `1Click` (`depositType: "CONFIDENTIAL_INTENTS"`) and `Defuse` (`intents.near`) JSON schema compatibility.
- **AnomaPay ($10,000 — Onchain Privacy Made Easy)** — shielded-pool intent support plus a deterministic, PII-free, LLM-readable explanation builder.
- **Nym ($10,000 — Network Privacy for Wallets, Apps, and Agents)** — strict 3-hop mixnet routing policy guard, operator/ASN diversity checks, clearnet metadata stripping, temporal coarsening, and deterministic **1024-byte fixed-block framing**.

> **Honest Scope & Cryptographic Disclaimer:** This repository is a **100% offline simulation and policy-enforcement reference implementation** using Python standard-library primitives (`SHA-256`, `BLAKE2b`, `HMAC`). It does **not** implement custom ZK-SNARK/STARK circuits, does **not** handle private keys or seed phrases, does **not** sign or broadcast onchain transactions, and makes **zero** network requests. Production deployments must substitute audited elliptic-curve commitments, zero-knowledge proofs, and live transport integrations.

---

## Architecture

```text
raw unsigned JSON intent (NEAR 1Click / Defuse / AnomaPay)
        │
        ▼
[1. Secret Boundary Guard]  ──► rejects private_key, seed, mnemonic, xprv, PEM, Bearer, signatures
        │
        ▼
[2. Zero-PII Sanitizer]     ──► strips IP/UA/email/session/GPS keys, redacts inline PII, buckets timestamps (300 s)
        │
        ▼
[3. Bid & Quote Engine]     ──► picks best simulated offline quote, wraps payload in deterministic 1024 B frames
        │                       + validates 5-layer Nym-style mixnet plan (entry + 3 distinct mixes + exit)
        ▼
[4. Shielded Commit & Tree] ──► domain-separated SHA-256/BLAKE2b Pedersen-like commitment
        │                       + append-only RFC-6962-style Merkle tree + inclusion proof
        │                       + deterministic per-intent nullifier derivation
        ▼
[5. Settle Proof & Audit]   ──► NullifierRegistry blocks double-spends
                                + SHA-256 hash-chained audit trail + stateless IntentVerifier
```

## Key Features

- **Zero Runtime Dependencies:** Pure Python 3.10+ stdlib (`hashlib`, `hmac`, `struct`, `json`, `re`, `argparse`).
- **Deterministic Intent Commitment & Nullifier Engine (`crypto_core.py`):**
  - Domain-separated hash-based Pedersen-like commitments (`commit_payload`, constant-time `verify_commitment`).
  - Domain-separated binary Merkle tree (`0x00` leaf / `0x01` node prefix) with serializable inclusion proofs (`verify_merkle_proof`).
  - `NullifierRegistry` preventing double-spends with `DoubleSpendError` and Merkle proof of spent nullifiers.
- **Zero-PII Metadata Stripping & Nym Mixnet Policy Guard (`privacy_guard.py`):**
  - Recursive PII key denylist, inline regex redaction (IPv4/IPv6/email/local paths), and timestamp bucketing (`300 s` default).
  - Deterministic fixed-block padding (`pad_frame` / `unpad_frame`) with `SIA1` magic header and strict multiple-of-`1024 B` validation.
  - `NymRoutingPolicy` enforcing ≥ 3 distinct mix hops, operator & ASN diversity, enabled cover traffic, clearnet stripping, and ≥ 50 ms mean delay budget.
- **Unsigned-Only Multi-Format Intent Schema (`intent_schema.py`):**
  - Parses **NEAR Intents 1Click** (`CONFIDENTIAL_INTENTS`), **NEAR Intents Defuse** (`intents.near`), and **AnomaPay** shielded-pool intents.
  - Enforces strict unsigned-only boundaries (`SecretBoundaryError` before metadata stripping).
- **Lifecycle Solver, Verifier & Audit Chain (`solver.py`):**
  - Simulates `bid -> quote -> shielded_commit -> settle_proof`.
  - Records every transition (including rejected double-spends) in `HashChainedAuditLog`.
  - `IntentVerifier.verify_bundle()` independently validates commitments, Merkle proofs, nullifier consistency, 1024 B frame roundtrip, mixnet policy, and audit chain integrity.
  - `build_llm_readable_explanation()` outputs a PII-free human/LLM-friendly summary with explicit security boundaries.

## Quick Start (100% Offline)

```bash
# Run the test suite (36 tests, zero network calls)
pytest

# Run the standalone offline demo (NEAR Intents confidential example)
python examples/run_demo.py

# Or invoke via CLI module
PYTHONPATH=src python -m shielded_intent_agent demo --input examples/sample_intent_request.json --out /tmp/proof_bundle.json
```

## Project Layout

```text
shielded-intent-agent/
├── LICENSE
├── pyproject.toml
├── README.md
├── examples/
│   ├── run_demo.py
│   └── sample_intent_request.json
├── src/shielded_intent_agent/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── crypto_core.py
│   ├── intent_schema.py
│   ├── privacy_guard.py
│   └── solver.py
└── tests/
    └── test_shielded_intent_agent.py
```

## Security Boundaries

| Guarantee | Status |
|---|---|
| Private keys / seed phrases / mnemonics accepted or stored | **Never** (hard rejected) |
| Signed transactions accepted in simulation | **Never** (hard rejected) |
| Live RPC / wallet / external API calls | **None** (100% offline) |
| Fixed-block framing | **1024 bytes** exact multiple (`SIA1` header) |
| Double-spend simulation | **Blocked** via `NullifierRegistry` |
| Audit log tampering | **Detected** via SHA-256 hash chain |
| Real onchain ZK-SNARK/STARK proofs | **Not implemented** (testnet/offline reference simulation) |

## References

- [BNB Chain Blog — Introducing the BNB Chain Privacy Hackathon ($65,000 in Base Prizes)](https://www.bnbchain.org/en/blog/introducing-the-bnb-chain-privacy-hackathon-with-65000-in-base-prizes)
- [HackQuest Hackathons Portal](https://www.hackquest.io/hackathons)
- [NEAR Intents Documentation](https://docs.near-intents.org/)

## License

MIT License — see [LICENSE](LICENSE).
