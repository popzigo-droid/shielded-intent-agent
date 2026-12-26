"""Comprehensive offline unit and integration tests for ShieldedIntentAgent."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
import sys

import pytest

from shielded_intent_agent import (
    DEFAULT_BLOCK_SIZE,
    CommitmentMerkleTree,
    DoubleSpendError,
    FrameValidationError,
    HashChainedAuditLog,
    IntentFormat,
    IntentValidationError,
    IntentVerifier,
    MerkleProof,
    NullifierRegistry,
    NymRoutingPolicy,
    PolicyViolationError,
    SecretBoundaryError,
    ShieldedIntentSolver,
    assert_no_secrets,
    bucket_timestamp,
    build_llm_readable_explanation,
    build_mixnet_envelope_plan,
    commit_payload,
    derive_nullifier,
    export_near_oneclick_quote_payload,
    pad_frame,
    parse_intent,
    sanitize_metadata,
    unpad_frame,
    verify_commitment,
    verify_merkle_proof,
)
from shielded_intent_agent.cli import main as cli_main
from shielded_intent_agent.crypto_core import InvalidProofError
from shielded_intent_agent.privacy_guard import MixnetHop, default_simulated_mixnet_hops
from shielded_intent_agent.solver import SolverQuoteError

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_BLIND_A = hashlib.sha256(b"test-blind-a").hexdigest()
SAMPLE_BLIND_B = hashlib.sha256(b"test-blind-b").hexdigest()
SAMPLE_NONCE_A = hashlib.sha256(b"test-nonce-a").hexdigest()
SAMPLE_NONCE_B = hashlib.sha256(b"test-nonce-b").hexdigest()


def _near_1click_intent(**overrides):
    data = {
        "intent_id": "near-001",
        "originAsset": "nep141:usdt.tether-token.near",
        "destinationAsset": "bsc:0x55d398326f99059ff775485246999027b3197955",
        "amount": "100000000",
        "max_slippage_bps": 100,
        "refundAddress": "refund-demo.near",
        "recipientAddress": "0x000000000000000000000000000000000000dEaD",
        "depositType": "CONFIDENTIAL_INTENTS",
        "deadline": "2027-01-15T23:59:00Z",
    }
    data.update(overrides)
    return data


def _anomapay_intent(**overrides):
    data = {
        "intent_id": "anoma-001",
        "format": "anomapay_shielded",
        "shielded_pool": "anomapay.bnb-testnet.pool",
        "asset_in": "bnb:usdc",
        "asset_out": "bnb:wbnb",
        "amount_in": "50000000",
        "min_amount_out": "49000000",
        "max_slippage_bps": 200,
        "recipient_commitment": "commit-alice-001",
        "refund_commitment": "commit-alice-refund",
        "privacy_level": "shielded",
        "deadline": "2027-01-15T20:00:00Z",
    }
    data.update(overrides)
    return data


def _defuse_intent(**overrides):
    data = {
        "intent_id": "defuse-001",
        "signer_id": "agent-unsigned.near",
        "verifying_contract": "intents.near",
        "deadline": "2027-01-15T21:00:00Z",
        "unsigned_only": True,
        "intents": [
            {
                "intent": "token_diff",
                "diff": {
                    "nep141:usdt.tether-token.near": "-1000000",
                    "bsc:0x55d398326f99059ff775485246999027b3197955": "990000",
                },
            }
        ],
    }
    data.update(overrides)
    return data


# --- Commitment, Merkle Tree & Nullifier Tests (1..10) ---


def test_01_commitment_deterministic_and_verifiable():
    payload = {"amount": "1000", "asset": "USDT"}
    c1 = commit_payload(payload, SAMPLE_BLIND_A)
    c2 = commit_payload({"asset": "USDT", "amount": "1000"}, SAMPLE_BLIND_A)
    assert c1.commitment_hex == c2.commitment_hex
    assert verify_commitment(payload, SAMPLE_BLIND_A, c1.commitment_hex) is True


def test_02_commitment_hiding_changes_with_blinding():
    payload = {"amount": "1000", "asset": "USDT"}
    c1 = commit_payload(payload, SAMPLE_BLIND_A)
    c2 = commit_payload(payload, SAMPLE_BLIND_B)
    assert c1.commitment_hex != c2.commitment_hex
    assert verify_commitment(payload, SAMPLE_BLIND_B, c1.commitment_hex) is False


def test_03_commitment_binding_fails_on_payload_tamper():
    c = commit_payload({"amount": "1000"}, SAMPLE_BLIND_A)
    assert verify_commitment({"amount": "1001"}, SAMPLE_BLIND_A, c.commitment_hex) is False


def test_04_commitment_rejects_bad_blinding_length():
    with pytest.raises(InvalidProofError):
        commit_payload({"amount": "1"}, "abcd")
    assert verify_commitment({"amount": "1"}, SAMPLE_BLIND_A, "not-hex") is False


def test_05_nullifier_deterministic_and_distinct():
    c1 = commit_payload({"id": 1}, SAMPLE_BLIND_A).commitment_hex
    c2 = commit_payload({"id": 2}, SAMPLE_BLIND_A).commitment_hex
    n1 = derive_nullifier(SAMPLE_NONCE_A, c1)
    n1_again = derive_nullifier(SAMPLE_NONCE_A, c1)
    n2 = derive_nullifier(SAMPLE_NONCE_A, c2)
    n3 = derive_nullifier(SAMPLE_NONCE_B, c1)
    assert n1 == n1_again
    assert n1 != n2
    assert n1 != n3
    assert len(n1) == 64


def test_06_merkle_tree_single_and_empty_roots():
    empty = CommitmentMerkleTree()
    assert empty.size == 0
    assert len(empty.root()) == 64
    leaf = hashlib.sha256(b"leaf-0").hexdigest()
    empty.append(leaf)
    proof = empty.prove(0)
    assert verify_merkle_proof(proof, empty.root()) is True


def test_07_merkle_tree_even_and_odd_counts_verify_all_leaves():
    for count in (2, 3, 4, 5, 7, 8):
        leaves = [hashlib.sha256(f"leaf-{i}".encode()).hexdigest() for i in range(count)]
        tree = CommitmentMerkleTree(leaves)
        root = tree.root()
        for idx in range(count):
            proof = tree.prove(idx)
            roundtrip = MerkleProof.from_dict(proof.to_dict())
            assert verify_merkle_proof(roundtrip, root) is True


def test_08_merkle_proof_rejects_tampered_leaf_or_root_or_step():
    leaves = [hashlib.sha256(f"leaf-{i}".encode()).hexdigest() for i in range(5)]
    tree = CommitmentMerkleTree(leaves)
    proof = tree.prove(2)
    wrong_leaf = MerkleProof(
        leaf_hex=leaves[0],
        leaf_index=2,
        root_hex=proof.root_hex,
        steps=proof.steps,
    )
    assert verify_merkle_proof(wrong_leaf, tree.root()) is False
    assert verify_merkle_proof(proof, hashlib.sha256(b"wrong-root").hexdigest()) is False


def test_09_merkle_tree_out_of_range_raises():
    tree = CommitmentMerkleTree([hashlib.sha256(b"only").hexdigest()])
    with pytest.raises(IndexError):
        tree.prove(1)
    with pytest.raises(IndexError):
        tree.prove(-1)


def test_10_nullifier_registry_blocks_double_spend_and_proves_membership():
    reg = NullifierRegistry()
    n1 = derive_nullifier(SAMPLE_NONCE_A, hashlib.sha256(b"c1").hexdigest())
    n2 = derive_nullifier(SAMPLE_NONCE_B, hashlib.sha256(b"c2").hexdigest())
    assert reg.is_spent(n1) is False
    p1 = reg.spend(n1)
    assert reg.is_spent(n1) is True
    assert reg.spent_count == 1
    assert verify_merkle_proof(p1, reg.root) is True
    with pytest.raises(DoubleSpendError):
        reg.spend(n1)
    p2 = reg.spend(n2)
    assert verify_merkle_proof(p2, reg.root) is True
    assert verify_merkle_proof(reg.prove_spent(n1), reg.root) is True


# --- Fixed 1024-byte Padding & Framing Tests (11..15) ---


def test_11_pad_frame_small_and_empty_are_exact_1024_bytes():
    for payload in (b"", b"x", b'{"intent":"hello"}', b"A" * 1016):
        frame = pad_frame(payload, block_size=DEFAULT_BLOCK_SIZE)
        assert len(frame) == 1024
        assert unpad_frame(frame, block_size=DEFAULT_BLOCK_SIZE) == payload


def test_12_pad_frame_boundary_1017_rolls_to_2048_bytes():
    payload = b"B" * 1017
    frame = pad_frame(payload, block_size=DEFAULT_BLOCK_SIZE)
    assert len(frame) == 2048
    assert unpad_frame(frame, block_size=DEFAULT_BLOCK_SIZE) == payload


def test_13_pad_frame_is_deterministic_with_same_seed():
    seed = hashlib.sha256(b"pad-seed").digest()
    f1 = pad_frame(b"deterministic", pad_seed=seed)
    f2 = pad_frame(b"deterministic", pad_seed=seed)
    f3 = pad_frame(b"deterministic", pad_seed=hashlib.sha256(b"other").digest())
    assert f1 == f2
    assert f1 != f3
    assert unpad_frame(f1) == unpad_frame(f3) == b"deterministic"


def test_14_unpad_frame_rejects_bad_magic_and_unaligned_length():
    good = pad_frame(b"hello")
    with pytest.raises(FrameValidationError):
        unpad_frame(good[:-1])
    with pytest.raises(FrameValidationError):
        unpad_frame(b"BAD!" + good[4:])
    with pytest.raises(FrameValidationError):
        unpad_frame(b"")


def test_15_unpad_frame_rejects_overflow_length_and_extra_block():
    good = bytearray(pad_frame(b"hi"))
    good[4:8] = (99999).to_bytes(4, "big")
    with pytest.raises(FrameValidationError):
        unpad_frame(bytes(good))
    with pytest.raises(FrameValidationError):
        unpad_frame(pad_frame(b"hi") + b"\x00" * DEFAULT_BLOCK_SIZE)


# --- Zero-PII Metadata Stripping & Temporal Bucketing Tests (16..20) ---


def test_16_sanitize_metadata_strips_pii_keys_recursively():
    dirty = {
        "intent_id": "i1",
        "ip_address": "203.0.113.5",
        "X-Forwarded-For": "198.51.100.7",
        "user-agent": "SecretBrowser/99",
        "nested": {
            "email": "alice@example.invalid",
            "device_id": "dev-123",
            "safe_note": "keep-this",
            "gps": {"lat": 48.1, "lon": 17.1},
        },
        "items": [{"session_id": "s-1", "amount": "10"}],
    }
    clean, report = sanitize_metadata(dirty)
    assert "ip_address" not in clean
    assert "X-Forwarded-For" not in clean
    assert "user-agent" not in clean
    assert "email" not in clean["nested"]
    assert "device_id" not in clean["nested"]
    assert "gps" not in clean["nested"]
    assert clean["nested"]["safe_note"] == "keep-this"
    assert clean["items"] == [{"amount": "10"}]
    assert "ip_address" in report["removed_keys"]
    assert "session_id" in report["removed_keys"]


def test_17_sanitize_metadata_redacts_inline_pii_strings():
    dirty = {
        "note": "Contact user@example.invalid from 203.0.113.8 or 2001:db8:85a3:0:0:8a2e:370:7334",
        "path_win": r"C:\example\folder\file.json",
        "path_unix": "/home/alice/wallet/notes.txt",
    }
    clean, report = sanitize_metadata(dirty)
    assert "user@example.invalid" not in clean["note"]
    assert "203.0.113.8" not in clean["note"]
    assert "2001:db8" not in clean["note"]
    assert "[REDACTED_PATH]" in clean["path_win"]
    assert "[REDACTED_PATH]" in clean["path_unix"]
    assert report["inline_redactions"] >= 5


def test_18_bucket_timestamp_coarsens_iso_and_epoch_consistently():
    b1 = bucket_timestamp("2027-01-10T12:01:12Z", window_seconds=300)
    b2 = bucket_timestamp("2027-01-10T12:04:59Z", window_seconds=300)
    b3 = bucket_timestamp("2027-01-10T12:05:00Z", window_seconds=300)
    assert b1 == b2
    assert b3 - b1 == 300
    assert bucket_timestamp(b1 + 17, window_seconds=300) == b1


def test_19_sanitize_metadata_buckets_temporal_keys():
    clean, report = sanitize_metadata(
        {"timestamp": "2027-01-10T12:03:45Z", "created_at": 1799582625},
        time_bucket_seconds=300,
    )
    assert clean["timestamp"] % 300 == 0
    assert clean["created_at"] % 300 == 0
    assert "timestamp" in report["bucketed_temporal_keys"]
    assert "created_at" in report["bucketed_temporal_keys"]


def test_20_sanitize_metadata_drops_unparseable_temporal_value():
    clean, report = sanitize_metadata({"timestamp": "not-a-timestamp"})
    assert "timestamp" not in clean
    assert "timestamp" in report["removed_keys"]


# --- Nym / Mixnet Routing Policy Guard Tests (21..24) ---


def test_21_mixnet_envelope_plan_builds_valid_3hop_onion_tags():
    frame = pad_frame(b'{"hello":"mixnet"}')
    plan = build_mixnet_envelope_plan(frame)
    assert plan.packet_size_bytes == 1024
    assert plan.frame_count == 1
    assert plan.hop_count == 5
    assert len(plan.layered_header_tags) == 5
    assert plan.clearnet_headers_stripped is True
    assert plan.simulation_only is True


def test_22_mixnet_policy_rejects_fewer_than_three_mix_hops():
    frame = pad_frame(b"x")
    short_hops = (
        MixnetHop("entry_gateway", "gw-1", "op-1", "asn-1"),
        MixnetHop("mix_1", "m-1", "op-2", "asn-2"),
        MixnetHop("mix_2", "m-2", "op-3", "asn-3"),
        MixnetHop("exit_gateway", "gw-2", "op-4", "asn-4"),
    )
    with pytest.raises(PolicyViolationError):
        build_mixnet_envelope_plan(frame, hops=short_hops)


def test_23_mixnet_policy_rejects_duplicate_operator_or_asn():
    frame = pad_frame(b"x")
    hops = list(default_simulated_mixnet_hops())
    hops[2] = MixnetHop("mix_2", "mix-l2-dup", hops[1].operator_id, "asn-group-9")
    with pytest.raises(PolicyViolationError):
        build_mixnet_envelope_plan(frame, hops=tuple(hops))

    hops2 = list(default_simulated_mixnet_hops())
    hops2[3] = MixnetHop("mix_3", "mix-l3-dup", "op-unique-9", hops2[0].asn_group)
    with pytest.raises(PolicyViolationError):
        build_mixnet_envelope_plan(frame, hops=tuple(hops2))


def test_24_mixnet_policy_rejects_disabled_cover_traffic_or_low_delay():
    frame = pad_frame(b"x")
    with pytest.raises(PolicyViolationError):
        build_mixnet_envelope_plan(frame, policy=NymRoutingPolicy(cover_traffic_enabled=False))
    with pytest.raises(PolicyViolationError):
        build_mixnet_envelope_plan(frame, policy=NymRoutingPolicy(min_mean_delay_ms=10))
    with pytest.raises(PolicyViolationError):
        build_mixnet_envelope_plan(frame, policy=NymRoutingPolicy(fixed_packet_size_bytes=512))
    with pytest.raises(PolicyViolationError):
        build_mixnet_envelope_plan(frame, cover_traffic_ratio=0.01)


# --- Schema Validation & Unsigned-Only Secret Boundary Tests (25..29) ---


def test_25_parse_near_1click_confidential_intent():
    parsed = parse_intent(_near_1click_intent())
    assert parsed.intent_format is IntentFormat.NEAR_INTENTS_1CLICK
    assert parsed.deposit_type == "CONFIDENTIAL_INTENTS"
    assert parsed.unsigned_only is True
    assert parsed.recipient_alias.startswith("recipient:")
    assert "dEaD" not in parsed.recipient_alias
    exported = export_near_oneclick_quote_payload(parsed)
    assert exported["depositType"] == "CONFIDENTIAL_INTENTS"
    assert exported["simulationOnly"] is True


def test_26_parse_near_defuse_and_anomapay_intents():
    defuse = parse_intent(_defuse_intent())
    assert defuse.intent_format is IntentFormat.NEAR_INTENTS_DEFUSE
    assert defuse.verifying_contract == "intents.near"
    assert defuse.amount_in == 1000000
    assert defuse.min_amount_out == 990000

    anoma = parse_intent(_anomapay_intent())
    assert anoma.intent_format is IntentFormat.ANOMAPAY_SHIELDED
    assert anoma.deposit_type == "SHIELDED_POOL"
    assert anoma.privacy_level == "shielded"


def test_27_secret_boundary_rejects_keys_mnemonics_pem_and_bearer():
    bad_payloads = [
        {"private_key": "0x" + "ab" * 32},
        {"nested": {"seed_phrase": "abandon abandon abandon"}},
        {"mnemonic": "word " * 12},
        {"note": "".join(["-----BEGIN ", "PRIVATE KEY", "-----"])},
        {"note": "".join(["xp", "rv", "9s21ZrQH143K2JF8RafpqtKiTbsbaxEeUaMnNHsm5o6wCW3z8ySyH4UxFVSfZ8n7ESu7fgir8imbZKLYVBxFPND1pniTZ81vKfd45EHKX73"])},
        {"auth": "Bearer eyJhbGciOiJIUzI1NiJ9.dummy"},
        {"wallet_key": "0x" + "11" * 32},
    ]
    for bad in bad_payloads:
        with pytest.raises(SecretBoundaryError):
            assert_no_secrets(bad)


def test_28_parse_intent_rejects_signed_payload_and_invalid_amounts():
    signed = _near_1click_intent(signature={"pubKey": "ed25519:abc", "value": "sig"})
    with pytest.raises(SecretBoundaryError):
        parse_intent(signed)
    with pytest.raises(IntentValidationError):
        parse_intent(_near_1click_intent(amount="0"))
    with pytest.raises(IntentValidationError):
        parse_intent(_near_1click_intent(amount="-5"))
    with pytest.raises(IntentValidationError):
        parse_intent({"unknown": "schema"})


def test_29_solver_blocks_secret_before_metadata_stripping():
    solver = ShieldedIntentSolver()
    with pytest.raises(SecretBoundaryError):
        solver.submit_bid(_near_1click_intent(private_key="0x" + "22" * 32))


# --- End-to-End Solver, Double-Spend, Audit Trail & CLI Tests (30..35) ---


def test_30_e2e_lifecycle_near_1click_and_verifier_pass():
    solver = ShieldedIntentSolver()
    raw = _near_1click_intent(
        ip_address="203.0.113.99",
        user_agent="AgentClient/1.0",
        email="alice@example.invalid",
        timestamp="2027-01-12T10:02:13Z",
    )
    bundle = solver.run_lifecycle(raw)
    checks = IntentVerifier.verify_bundle(bundle)
    assert checks["all_passed"] is True
    assert bundle.simulation_only is True
    assert bundle.unsigned_only is True
    assert len(bytes.fromhex(bundle.quote.padded_frame_hex)) == 1024
    assert [e["stage"] for e in bundle.audit_trail] == [
        "bid",
        "quote",
        "shielded_commit",
        "settle_proof",
    ]
    serialized = json.dumps(bundle.to_dict())
    assert "203.0.113.99" not in serialized
    assert "alice@example.invalid" not in serialized
    assert "AgentClient/1.0" not in serialized


def test_31_e2e_lifecycle_anomapay_and_llm_readable_explanation():
    solver = ShieldedIntentSolver()
    bundle = solver.run_lifecycle(_anomapay_intent())
    checks = IntentVerifier.verify_bundle(bundle)
    assert checks["all_passed"] is True
    explanation = build_llm_readable_explanation(bundle)
    assert explanation["format"] == "anomapay_shielded"
    assert explanation["security_boundaries"]["private_keys_handled"] is False
    assert explanation["security_boundaries"]["live_network_calls"] is False
    assert explanation["security_boundaries"]["unsigned_only"] is True


def test_32_e2e_blocks_double_spend_and_records_audit_event():
    solver = ShieldedIntentSolver()
    bid = solver.submit_bid(_near_1click_intent())
    quote = solver.generate_quote(bid)
    rec = solver.create_shielded_commit(bid, quote)
    bundle1 = solver.settle_proof(bid, quote, rec)
    assert IntentVerifier.verify_bundle(bundle1)["all_passed"] is True

    with pytest.raises(DoubleSpendError):
        solver.settle_proof(bid, quote, rec)
    assert solver.audit_log.entries[-1].stage == "double_spend_blocked"
    assert HashChainedAuditLog.verify_entries(solver.audit_log.to_list()) is True


def test_33_solver_rejects_unachievable_min_amount_out():
    solver = ShieldedIntentSolver()
    bid = solver.submit_bid(_near_1click_intent(amount="1000", minAmountOut="1000", max_slippage_bps=0))
    with pytest.raises(SolverQuoteError):
        solver.generate_quote(bid)


def test_34_verifier_detects_tampered_audit_log_and_frame():
    solver = ShieldedIntentSolver()
    bundle = solver.run_lifecycle(_defuse_intent())
    assert IntentVerifier.verify_bundle(bundle)["all_passed"] is True

    tampered_audit = copy.deepcopy(bundle.audit_trail)
    tampered_audit[0]["summary"]["intent_id"] = "tampered"
    assert HashChainedAuditLog.verify_entries(tampered_audit) is False

    bad_bundle = copy.copy(bundle)
    object.__setattr__(bad_bundle, "audit_trail", tampered_audit)
    checks = IntentVerifier.verify_bundle(bad_bundle)
    assert checks["audit_chain_valid"] is False
    assert checks["all_passed"] is False


def test_35_cli_demo_command_succeeds_and_writes_bundle(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    out_file = tmp_path / "proof_bundle.json"
    sample_file = REPO_ROOT / "examples" / "sample_intent_request.json"
    rc = cli_main(["demo", "--input", str(sample_file), "--out", str(out_file)])
    assert rc == 0
    assert out_file.exists()
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["verification"]["all_passed"] is True
    assert data["bundle"]["unsigned_only"] is True
    assert data["bundle"]["quote"]["padded_frame_bytes"] == 1024
    stdout_data = json.loads(capsys.readouterr().out)
    assert stdout_data["verification"]["all_passed"] is True


# --- Public Repository Hygiene / Zero-Leak Guard (36) ---


def test_36_public_repo_hygiene_no_local_paths_lan_ips_or_internal_leaks():
    forbidden_patterns = [
        re.compile("".join([r"C:\\", "Use", "rs", r"\\"]), re.IGNORECASE),
        re.compile("".join(["/", "ho", "me/", r"[a-zA-Z0-9_-]+/"])),
        re.compile("".join(["192", r"\.168", r"\.\d+\.\d+"])),
        re.compile(r"\b10\.\d+\.\d+\.\d+\b"),
        re.compile("".join(["-----BEGIN ", "[A-Z ]*", "PRIVATE KEY-----"])),
        re.compile("".join([r"\b", "xp", "rv", r"[1-9A-HJ-NP-Za-km-z]{20,}\b"])),
        re.compile(r"math\.(sin|cos)\s*\("),  # Zero synthetic load patterns
    ]
    skip_dirs = {"__pycache__", ".pytest_cache", ".git", "build", "dist"}
    skip_files = {Path(__file__).name}
    checked = 0
    for path in REPO_ROOT.rglob("*"):
        if any(part in skip_dirs for part in path.parts):
            continue
        if not path.is_file() or path.name in skip_files or path.name.startswith("LOCAL_"):
            continue
        if path.suffix.lower() not in {".py", ".md", ".toml", ".json", ".txt", ""}:
            continue
        if path.name.upper().startswith("SK_"):
            continue
        content = path.read_text(encoding="utf-8")
        checked += 1
        for pat in forbidden_patterns:
            match = pat.search(content)
            assert match is None, f"Hygiene leak '{match.group(0)}' found in {path.relative_to(REPO_ROOT)}"
    assert checked >= 8
