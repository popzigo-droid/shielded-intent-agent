"""Offline solver, verifier, and hash-chained audit trail for ShieldedIntentAgent.

Implements the full simulated lifecycle:
    bid -> quote -> shielded_commit -> settle_proof
All values are offline deterministic simulations with unsigned-only safety boundaries.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from typing import Any

from .crypto_core import (
    CommitmentMerkleTree,
    DoubleSpendError,
    MerkleProof,
    NullifierRegistry,
    PedersenLikeCommitment,
    canonical_json_bytes,
    commit_payload,
    derive_nullifier,
    verify_commitment,
    verify_merkle_proof,
)
from .intent_schema import NormalizedIntent, parse_intent
from .privacy_guard import (
    DEFAULT_BLOCK_SIZE,
    FrameValidationError,
    MixnetEnvelopePlan,
    NymRoutingPolicy,
    build_mixnet_envelope_plan,
    pad_frame,
    sanitize_metadata,
    unpad_frame,
)

GENESIS_AUDIT_HASH = "0" * 64


class SolverQuoteError(ValueError):
    """Raised when no simulated solver quote satisfies the intent constraints."""


class AuditIntegrityError(ValueError):
    """Raised when the hash-chained audit trail fails verification."""


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    stage: str
    payload_hash: str
    prev_hash: str
    entry_hash: str
    summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "stage": self.stage,
            "payload_hash": self.payload_hash,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "summary": self.summary,
        }


class HashChainedAuditLog:
    """Append-only SHA-256 hash-chained audit log without PII or clearnet metadata."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def head_hash(self) -> str:
        return self._entries[-1].entry_hash if self._entries else GENESIS_AUDIT_HASH

    def record(self, stage: str, summary: dict[str, Any]) -> AuditEntry:
        clean_summary, _ = sanitize_metadata(summary)
        seq = len(self._entries)
        prev_hash = self.head_hash()
        payload_hash = hashlib.sha256(canonical_json_bytes(clean_summary)).hexdigest()
        material = {
            "seq": seq,
            "stage": stage,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
        }
        entry_hash = hashlib.sha256(canonical_json_bytes(material)).hexdigest()
        entry = AuditEntry(
            seq=seq,
            stage=stage,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            summary=clean_summary,
        )
        self._entries.append(entry)
        return entry

    def to_list(self) -> list[dict[str, Any]]:
        return [e.to_dict() for e in self._entries]

    @staticmethod
    def verify_entries(entries: list[dict[str, Any]]) -> bool:
        expected_prev = GENESIS_AUDIT_HASH
        for expected_seq, item in enumerate(entries):
            try:
                seq = int(item["seq"])
                stage = str(item["stage"])
                prev_hash = str(item["prev_hash"])
                payload_hash = str(item["payload_hash"])
                entry_hash = str(item["entry_hash"])
                summary = item["summary"]
            except (KeyError, TypeError, ValueError):
                return False
            if seq != expected_seq or not hmac.compare_digest(prev_hash, expected_prev):
                return False
            recomputed_payload = hashlib.sha256(canonical_json_bytes(summary)).hexdigest()
            if not hmac.compare_digest(payload_hash, recomputed_payload):
                return False
            material = {
                "seq": seq,
                "stage": stage,
                "payload_hash": recomputed_payload,
                "prev_hash": prev_hash,
            }
            recomputed_entry = hashlib.sha256(canonical_json_bytes(material)).hexdigest()
            if not hmac.compare_digest(entry_hash, recomputed_entry):
                return False
            expected_prev = entry_hash
        return True


@dataclass(frozen=True)
class IntentBid:
    normalized_intent: NormalizedIntent
    sanitization_report: dict[str, Any]
    bid_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "normalized_intent": self.normalized_intent.to_dict(),
            "sanitization_report": self.sanitization_report,
            "bid_hash": self.bid_hash,
        }


@dataclass(frozen=True)
class SolverQuote:
    solver_id: str
    quote_id: str
    origin_asset: str
    destination_asset: str
    amount_in: str
    amount_out: str
    fee_bps: int
    slippage_bps: int
    envelope_plan: MixnetEnvelopePlan
    padded_frame_hex: str
    mode: str = "SIMULATED_OFFLINE_QUOTE"

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "solver_id": self.solver_id,
            "quote_id": self.quote_id,
            "origin_asset": self.origin_asset,
            "destination_asset": self.destination_asset,
            "amount_in": self.amount_in,
            "amount_out": self.amount_out,
            "fee_bps": self.fee_bps,
            "slippage_bps": self.slippage_bps,
            "padded_frame_bytes": len(bytes.fromhex(self.padded_frame_hex)),
            "envelope_plan": self.envelope_plan.to_dict(),
            "padded_frame_hex": self.padded_frame_hex,
        }


@dataclass(frozen=True)
class ShieldedCommitmentRecord:
    commitment: PedersenLikeCommitment
    blinding_hex: str
    nullifier_nonce_hex: str
    nullifier_hex: str
    commitment_proof: MerkleProof
    committed_payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "commitment": self.commitment.to_dict(),
            "blinding_hex": self.blinding_hex,
            "nullifier_nonce_hex": self.nullifier_nonce_hex,
            "nullifier_hex": self.nullifier_hex,
            "commitment_proof": self.commitment_proof.to_dict(),
            "committed_payload": self.committed_payload,
        }


@dataclass(frozen=True)
class SettlementProofBundle:
    bid: IntentBid
    quote: SolverQuote
    shielded_record: ShieldedCommitmentRecord
    nullifier_proof: MerkleProof
    commitment_tree_root: str
    nullifier_tree_root: str
    audit_trail: list[dict[str, Any]]
    audit_head_hash: str
    simulation_only: bool = True
    unsigned_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "simulation_only": self.simulation_only,
            "unsigned_only": self.unsigned_only,
            "bid": self.bid.to_dict(),
            "quote": self.quote.to_dict(),
            "shielded_record": self.shielded_record.to_dict(),
            "nullifier_proof": self.nullifier_proof.to_dict(),
            "commitment_tree_root": self.commitment_tree_root,
            "nullifier_tree_root": self.nullifier_tree_root,
            "audit_head_hash": self.audit_head_hash,
            "audit_trail": self.audit_trail,
        }


def _derive_deterministic_32bytes(seed_label: str) -> str:
    return hashlib.sha256(seed_label.encode("utf-8")).hexdigest()


def export_near_oneclick_quote_payload(intent: NormalizedIntent) -> dict[str, Any]:
    """Export an unsigned NEAR Intents 1Click-compatible quote request object."""
    return {
        "amount": str(intent.amount_in),
        "originAsset": intent.origin_asset,
        "destinationAsset": intent.destination_asset,
        "refundAddress": intent.refund_alias,
        "recipientAddress": intent.recipient_alias,
        "depositType": "CONFIDENTIAL_INTENTS",
        "recipientType": "INTENTS",
        "slippageTolerance": intent.max_slippage_bps,
        "simulationOnly": True,
    }


def build_llm_readable_explanation(bundle: SettlementProofBundle) -> dict[str, Any]:
    """Generate a PII-free, human/LLM-friendly summary (AnomaPay usability helper)."""
    intent = bundle.bid.normalized_intent
    return {
        "intent_id": intent.intent_id,
        "format": intent.intent_format.value,
        "what_happened": (
            f"Simulated confidential route for {intent.amount_in} units of {intent.origin_asset} "
            f"to at least {intent.min_amount_out} units of {intent.destination_asset} "
            f"(quoted {bundle.quote.amount_out}, fee {bundle.quote.fee_bps} bps)."
        ),
        "what_stayed_private": [
            "Raw sender/recipient addresses replaced with deterministic opaque aliases",
            f"Network PII keys stripped: {bundle.bid.sanitization_report['removed_keys']}",
            "Timestamps coarsened into fixed 300-second buckets",
            f"Payload padded to uniform {DEFAULT_BLOCK_SIZE}-byte blocks for mixnet framing",
            f"Simulated {bundle.quote.envelope_plan.hop_count}-hop mixnet route with cover traffic",
        ],
        "what_is_verifiable": [
            f"Commitment leaf: {bundle.shielded_record.commitment.commitment_hex}",
            f"Commitment Merkle root: {bundle.commitment_tree_root}",
            f"Spent nullifier root: {bundle.nullifier_tree_root}",
            f"Audit chain head: {bundle.audit_head_hash}",
        ],
        "security_boundaries": {
            "unsigned_only": True,
            "simulation_only": True,
            "private_keys_handled": False,
            "live_network_calls": False,
        },
    }


class ShieldedIntentSolver:
    """Offline privacy-preserving solver implementing bid -> quote -> commit -> settle."""

    def __init__(
        self,
        *,
        policy: NymRoutingPolicy | None = None,
        solver_fees_bps: tuple[tuple[str, int], ...] = (
            ("solver-alpha-testnet", 25),
            ("solver-beta-testnet", 18),
            ("solver-gamma-testnet", 32),
        ),
    ) -> None:
        self.policy = policy or NymRoutingPolicy()
        self.solver_fees_bps = solver_fees_bps
        self.commitment_tree = CommitmentMerkleTree()
        self.nullifier_registry = NullifierRegistry()
        self.audit_log = HashChainedAuditLog()

    def submit_bid(self, raw_intent: dict[str, Any], *, time_bucket_seconds: int = 300) -> IntentBid:
        """Stage 1 (bid): reject secrets, strip PII metadata, validate & normalize intent."""
        # Secret inspection happens BEFORE stripping so secret keys never silently vanish.
        from .intent_schema import assert_no_secrets

        assert_no_secrets(raw_intent)
        sanitized, report = sanitize_metadata(raw_intent, time_bucket_seconds=time_bucket_seconds)
        normalized = parse_intent(sanitized, time_bucket_seconds=time_bucket_seconds)
        bid_hash = hashlib.sha256(canonical_json_bytes(normalized.to_dict())).hexdigest()
        bid = IntentBid(
            normalized_intent=normalized,
            sanitization_report=report,
            bid_hash=bid_hash,
        )
        self.audit_log.record(
            "bid",
            {
                "intent_id": normalized.intent_id,
                "format": normalized.intent_format.value,
                "bid_hash": bid_hash,
                "removed_pii_keys": report["removed_keys"],
                "inline_redactions": report["inline_redactions"],
                "unsigned_only": True,
            },
        )
        return bid

    def generate_quote(self, bid: IntentBid, *, cover_traffic_ratio: float = 0.25) -> SolverQuote:
        """Stage 2 (quote): pick best deterministic offline quote & wrap in 1024 B mixnet frame."""
        intent = bid.normalized_intent
        candidates: list[tuple[str, int, int]] = []
        for solver_id, fee_bps in self.solver_fees_bps:
            if fee_bps < 0 or fee_bps > 1000:
                continue
            slippage_bps = min(fee_bps, intent.max_slippage_bps)
            out_amount = (intent.amount_in * (10000 - fee_bps)) // 10000
            if out_amount >= intent.min_amount_out:
                candidates.append((solver_id, fee_bps, out_amount))
        if not candidates:
            self.audit_log.record(
                "quote_rejected",
                {"intent_id": intent.intent_id, "reason": "min_amount_out_not_met"},
            )
            raise SolverQuoteError(
                f"No simulated quote satisfies min_amount_out={intent.min_amount_out} "
                f"for amount_in={intent.amount_in}."
            )
        # Highest output amount wins; tie-break deterministically by solver_id.
        best_solver, best_fee_bps, best_out = sorted(candidates, key=lambda c: (-c[2], c[0]))[0]
        quote_id = hashlib.sha256(
            f"SIA:QUOTE:v1:{bid.bid_hash}:{best_solver}:{best_out}".encode("utf-8")
        ).hexdigest()[:24]

        frame_payload = canonical_json_bytes(
            {
                "bid_hash": bid.bid_hash,
                "quote_id": quote_id,
                "solver_id": best_solver,
                "origin_asset": intent.origin_asset,
                "destination_asset": intent.destination_asset,
                "amount_in": str(intent.amount_in),
                "amount_out": str(best_out),
                "fee_bps": best_fee_bps,
                "deadline_bucket": intent.deadline_bucket,
            }
        )
        pad_seed = hashlib.sha256(f"SIA:PADSEED:v1:{quote_id}".encode("utf-8")).digest()
        padded = pad_frame(frame_payload, block_size=DEFAULT_BLOCK_SIZE, pad_seed=pad_seed)
        envelope_plan = build_mixnet_envelope_plan(
            padded,
            policy=self.policy,
            cover_traffic_ratio=cover_traffic_ratio,
        )
        quote = SolverQuote(
            solver_id=best_solver,
            quote_id=quote_id,
            origin_asset=intent.origin_asset,
            destination_asset=intent.destination_asset,
            amount_in=str(intent.amount_in),
            amount_out=str(best_out),
            fee_bps=best_fee_bps,
            slippage_bps=best_fee_bps,
            envelope_plan=envelope_plan,
            padded_frame_hex=padded.hex(),
        )
        self.audit_log.record(
            "quote",
            {
                "intent_id": intent.intent_id,
                "quote_id": quote_id,
                "solver_id": best_solver,
                "fee_bps": best_fee_bps,
                "frame_bytes": len(padded),
                "hop_count": envelope_plan.hop_count,
                "route_id": envelope_plan.route_id,
            },
        )
        return quote

    def create_shielded_commit(
        self,
        bid: IntentBid,
        quote: SolverQuote,
        *,
        blinding_hex: str | None = None,
        nullifier_nonce_hex: str | None = None,
    ) -> ShieldedCommitmentRecord:
        """Stage 3 (shielded_commit): commit to bid+quote, append to Merkle tree, derive nullifier."""
        intent = bid.normalized_intent
        b_hex = blinding_hex or _derive_deterministic_32bytes(
            f"SIA:BLINDING:v1:{bid.bid_hash}:{quote.quote_id}"
        )
        n_hex = nullifier_nonce_hex or _derive_deterministic_32bytes(
            f"SIA:NONCE:v1:{intent.intent_id}:{quote.quote_id}"
        )
        committed_payload = {
            "bid_hash": bid.bid_hash,
            "quote_id": quote.quote_id,
            "origin_asset": intent.origin_asset,
            "destination_asset": intent.destination_asset,
            "amount_in": str(intent.amount_in),
            "amount_out": quote.amount_out,
            "deadline_bucket": intent.deadline_bucket,
            "route_id": quote.envelope_plan.route_id,
            "unsigned_only": True,
        }
        commitment = commit_payload(committed_payload, b_hex)
        leaf_index = self.commitment_tree.append(commitment.commitment_hex)
        proof = self.commitment_tree.prove(leaf_index)
        nullifier = derive_nullifier(n_hex, commitment.commitment_hex)

        record = ShieldedCommitmentRecord(
            commitment=commitment,
            blinding_hex=b_hex,
            nullifier_nonce_hex=n_hex,
            nullifier_hex=nullifier,
            commitment_proof=proof,
            committed_payload=committed_payload,
        )
        self.audit_log.record(
            "shielded_commit",
            {
                "intent_id": intent.intent_id,
                "commitment": commitment.commitment_hex,
                "leaf_index": leaf_index,
                "commitment_root": proof.root_hex,
                "nullifier_prefix": nullifier[:16],
            },
        )
        return record

    def settle_proof(self, bid: IntentBid, quote: SolverQuote, record: ShieldedCommitmentRecord) -> SettlementProofBundle:
        """Stage 4 (settle_proof): spend nullifier (blocks double-spend) and emit proof bundle."""
        try:
            nullifier_proof = self.nullifier_registry.spend(record.nullifier_hex)
        except DoubleSpendError:
            self.audit_log.record(
                "double_spend_blocked",
                {
                    "intent_id": bid.normalized_intent.intent_id,
                    "nullifier_prefix": record.nullifier_hex[:16],
                },
            )
            raise

        self.audit_log.record(
            "settle_proof",
            {
                "intent_id": bid.normalized_intent.intent_id,
                "quote_id": quote.quote_id,
                "nullifier_prefix": record.nullifier_hex[:16],
                "nullifier_root": self.nullifier_registry.root,
                "commitment_root": self.commitment_tree.root(),
            },
        )
        return SettlementProofBundle(
            bid=bid,
            quote=quote,
            shielded_record=record,
            nullifier_proof=nullifier_proof,
            commitment_tree_root=self.commitment_tree.root(),
            nullifier_tree_root=self.nullifier_registry.root,
            audit_trail=self.audit_log.to_list(),
            audit_head_hash=self.audit_log.head_hash(),
            simulation_only=True,
            unsigned_only=True,
        )

    def run_lifecycle(
        self,
        raw_intent: dict[str, Any],
        *,
        blinding_hex: str | None = None,
        nullifier_nonce_hex: str | None = None,
        cover_traffic_ratio: float = 0.25,
    ) -> SettlementProofBundle:
        """Execute full offline lifecycle: bid -> quote -> shielded_commit -> settle_proof."""
        bid = self.submit_bid(raw_intent)
        quote = self.generate_quote(bid, cover_traffic_ratio=cover_traffic_ratio)
        record = self.create_shielded_commit(
            bid,
            quote,
            blinding_hex=blinding_hex,
            nullifier_nonce_hex=nullifier_nonce_hex,
        )
        return self.settle_proof(bid, quote, record)


class IntentVerifier:
    """Stateless verifier for ``SettlementProofBundle`` artifacts."""

    @staticmethod
    def verify_bundle(
        bundle: SettlementProofBundle,
        *,
        expected_commitment_root: str | None = None,
        expected_nullifier_root: str | None = None,
        policy: NymRoutingPolicy | None = None,
    ) -> dict[str, bool]:
        """Verify every cryptographic, framing, routing, and audit invariant."""
        active_policy = policy or NymRoutingPolicy()
        rec = bundle.shielded_record

        commitment_ok = verify_commitment(
            rec.committed_payload,
            rec.blinding_hex,
            rec.commitment.commitment_hex,
        )
        merkle_ok = verify_merkle_proof(
            rec.commitment_proof,
            expected_root_hex=expected_commitment_root or bundle.commitment_tree_root,
        )
        expected_nullifier = derive_nullifier(
            rec.nullifier_nonce_hex,
            rec.commitment.commitment_hex,
        )
        nullifier_ok = hmac.compare_digest(expected_nullifier, rec.nullifier_hex) and verify_merkle_proof(
            bundle.nullifier_proof,
            expected_root_hex=expected_nullifier_root or bundle.nullifier_tree_root,
        )

        frame_ok = False
        try:
            raw_frame = bytes.fromhex(bundle.quote.padded_frame_hex)
            unpadded = unpad_frame(raw_frame, block_size=DEFAULT_BLOCK_SIZE)
            frame_ok = len(raw_frame) % DEFAULT_BLOCK_SIZE == 0 and len(unpadded) > 0
            if frame_ok:
                import json

                decoded = json.loads(unpadded.decode("utf-8"))
                frame_ok = (
                    decoded.get("quote_id") == bundle.quote.quote_id
                    and decoded.get("bid_hash") == bundle.bid.bid_hash
                )
        except (ValueError, FrameValidationError, UnicodeDecodeError):
            frame_ok = False

        routing_ok = False
        try:
            active_policy.validate_hops(bundle.quote.envelope_plan.hops)
            routing_ok = (
                bundle.quote.envelope_plan.packet_size_bytes == DEFAULT_BLOCK_SIZE
                and bundle.quote.envelope_plan.clearnet_headers_stripped
                and bundle.quote.envelope_plan.simulation_only
            )
        except Exception:
            routing_ok = False

        audit_ok = HashChainedAuditLog.verify_entries(bundle.audit_trail) and (
            bool(bundle.audit_trail)
            and hmac.compare_digest(bundle.audit_trail[-1]["entry_hash"], bundle.audit_head_hash)
        )
        unsigned_ok = bool(bundle.unsigned_only and bundle.bid.normalized_intent.unsigned_only)

        checks = {
            "commitment_valid": commitment_ok,
            "commitment_merkle_valid": merkle_ok,
            "nullifier_and_merkle_valid": nullifier_ok,
            "padded_frame_1024_valid": frame_ok,
            "mixnet_policy_valid": routing_ok,
            "audit_chain_valid": audit_ok,
            "unsigned_boundary_valid": unsigned_ok,
        }
        checks["all_passed"] = all(checks.values())
        return checks
