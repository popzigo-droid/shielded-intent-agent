"""Deterministic commitment, nullifier, and Merkle tree primitives (stdlib only).

IMPORTANT SECURITY NOTE:
This module provides domain-separated hash-based Pedersen-like commitments using
SHA-256 and BLAKE2b for offline simulation and auditability. It does NOT claim to
be a zero-knowledge SNARK/STARK proving system. Production onchain deployment
must substitute audited elliptic-curve commitments and ZK circuits.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
from typing import Any

DOMAIN_COMMIT = b"SIA:COMMIT:v1:"
DOMAIN_PAYLOAD = b"SIA:PAYLOAD:v1:"
DOMAIN_BLIND = b"SIA:BLIND:v1:"
DOMAIN_NULLIFIER = b"SIA:NULLIFIER:v1:"
DOMAIN_LEAF = b"\x00"
DOMAIN_NODE = b"\x01"
DOMAIN_EMPTY_TREE = b"SIA:EMPTY_TREE:v1"


class DoubleSpendError(ValueError):
    """Raised when a nullifier has already been spent."""


class InvalidProofError(ValueError):
    """Raised when a cryptographic proof or input hex digest is malformed."""


def canonical_json_bytes(data: Any) -> bytes:
    """Serialize data deterministically into compact UTF-8 JSON bytes."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _validate_hex_bytes(value: str, *, field_name: str, expected_len: int | None = None) -> bytes:
    if not isinstance(value, str) or len(value) % 2 != 0:
        raise InvalidProofError(f"{field_name} must be an even-length hexadecimal string.")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise InvalidProofError(f"{field_name} contains invalid hex characters.") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise InvalidProofError(
            f"{field_name} must be {expected_len} bytes ({expected_len * 2} hex chars)."
        )
    return raw


def _blake2b_32(domain: bytes, data: bytes) -> bytes:
    return hashlib.blake2b(domain + data, digest_size=32).digest()


@dataclass(frozen=True)
class PedersenLikeCommitment:
    """Immutable binding record for a domain-separated hash commitment."""

    commitment_hex: str
    payload_digest_hex: str
    blinding_digest_hex: str
    scheme: str = "sha256-blake2b-domain-separated-v1"

    def to_dict(self) -> dict[str, str]:
        return {
            "scheme": self.scheme,
            "commitment": self.commitment_hex,
            "payload_digest": self.payload_digest_hex,
            "blinding_digest": self.blinding_digest_hex,
        }


def commit_payload(payload: Any, blinding_hex: str) -> PedersenLikeCommitment:
    """Compute a deterministic hiding/binding commitment over ``payload``.

    C = SHA-256(DOMAIN_COMMIT || BLAKE2b_32(DOMAIN_PAYLOAD || canonical_json)
                              || BLAKE2b_32(DOMAIN_BLIND || blinding_bytes))
    """
    blinding_bytes = _validate_hex_bytes(blinding_hex, field_name="blinding_hex", expected_len=32)
    payload_bytes = payload if isinstance(payload, bytes) else canonical_json_bytes(payload)
    payload_digest = _blake2b_32(DOMAIN_PAYLOAD, payload_bytes)
    blinding_digest = _blake2b_32(DOMAIN_BLIND, blinding_bytes)
    commitment = hashlib.sha256(DOMAIN_COMMIT + payload_digest + blinding_digest).digest()
    return PedersenLikeCommitment(
        commitment_hex=commitment.hex(),
        payload_digest_hex=payload_digest.hex(),
        blinding_digest_hex=blinding_digest.hex(),
    )


def verify_commitment(payload: Any, blinding_hex: str, expected_commitment_hex: str) -> bool:
    """Verify a Pedersen-like commitment in constant time."""
    try:
        recomputed = commit_payload(payload, blinding_hex)
        _validate_hex_bytes(expected_commitment_hex, field_name="expected_commitment_hex", expected_len=32)
    except InvalidProofError:
        return False
    return hmac.compare_digest(recomputed.commitment_hex, expected_commitment_hex.lower())


def derive_nullifier(nullifier_nonce_hex: str, commitment_hex: str) -> str:
    """Derive a deterministic per-intent nullifier hex digest.

    Note: ``nullifier_nonce_hex`` is a per-intent ephemeral nonce — NOT a wallet seed.
    """
    nonce_bytes = _validate_hex_bytes(nullifier_nonce_hex, field_name="nullifier_nonce_hex", expected_len=32)
    commitment_bytes = _validate_hex_bytes(commitment_hex, field_name="commitment_hex", expected_len=32)
    return _blake2b_32(DOMAIN_NULLIFIER, nonce_bytes + commitment_bytes).hex()


def _hash_leaf(leaf_bytes: bytes) -> bytes:
    return hashlib.sha256(DOMAIN_LEAF + leaf_bytes).digest()


def _hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(DOMAIN_NODE + left + right).digest()


@dataclass(frozen=True)
class MerkleProofStep:
    """Single sibling step along a Merkle inclusion path."""

    sibling_hex: str
    position: str  # "left" or "right" (side of the sibling relative to running hash)

    def to_dict(self) -> dict[str, str]:
        return {"sibling": self.sibling_hex, "position": self.position}


@dataclass(frozen=True)
class MerkleProof:
    """Serializable Merkle inclusion proof for a commitment leaf."""

    leaf_hex: str
    leaf_index: int
    root_hex: str
    steps: tuple[MerkleProofStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf": self.leaf_hex,
            "leaf_index": self.leaf_index,
            "root": self.root_hex,
            "steps": [step.to_dict() for step in self.steps],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "MerkleProof":
        raw_steps = data.get("steps", [])
        steps = tuple(
            MerkleProofStep(sibling_hex=str(s["sibling"]), position=str(s["position"]))
            for s in raw_steps
        )
        return cls(
            leaf_hex=str(data["leaf"]),
            leaf_index=int(data["leaf_index"]),
            root_hex=str(data["root"]),
            steps=steps,
        )


def verify_merkle_proof(proof: MerkleProof, expected_root_hex: str | None = None) -> bool:
    """Verify a Merkle inclusion proof using RFC-6962-style domain separation."""
    try:
        current = _hash_leaf(_validate_hex_bytes(proof.leaf_hex, field_name="leaf_hex", expected_len=32))
        target_root = (
            _validate_hex_bytes(expected_root_hex, field_name="expected_root_hex", expected_len=32).hex()
            if expected_root_hex is not None
            else _validate_hex_bytes(proof.root_hex, field_name="root_hex", expected_len=32).hex()
        )
        for step in proof.steps:
            sibling = _validate_hex_bytes(step.sibling_hex, field_name="sibling_hex", expected_len=32)
            if step.position == "left":
                current = _hash_node(sibling, current)
            elif step.position == "right":
                current = _hash_node(current, sibling)
            else:
                return False
    except InvalidProofError:
        return False
    return hmac.compare_digest(current.hex(), target_root) and hmac.compare_digest(
        proof.root_hex.lower(), target_root
    )


class CommitmentMerkleTree:
    """Append-only binary Merkle tree with domain-separated leaf and node hashes."""

    def __init__(self, leaves_hex: list[str] | None = None) -> None:
        self._leaves: list[str] = []
        if leaves_hex:
            for leaf in leaves_hex:
                self.append(leaf)

    @property
    def size(self) -> int:
        return len(self._leaves)

    @property
    def leaves(self) -> tuple[str, ...]:
        return tuple(self._leaves)

    def append(self, leaf_hex: str) -> int:
        normalized = _validate_hex_bytes(leaf_hex, field_name="leaf_hex", expected_len=32).hex()
        idx = len(self._leaves)
        self._leaves.append(normalized)
        return idx

    def _build_levels(self) -> list[list[bytes]]:
        if not self._leaves:
            return []
        level = [_hash_leaf(bytes.fromhex(leaf)) for leaf in self._leaves]
        levels = [level]
        while len(level) > 1:
            next_level: list[bytes] = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else left
                next_level.append(_hash_node(left, right))
            level = next_level
            levels.append(level)
        return levels

    def root(self) -> str:
        if not self._leaves:
            return hashlib.sha256(DOMAIN_EMPTY_TREE).hexdigest()
        return self._build_levels()[-1][0].hex()

    def prove(self, leaf_index: int) -> MerkleProof:
        if leaf_index < 0 or leaf_index >= len(self._leaves):
            raise IndexError(f"Leaf index {leaf_index} out of range for tree size {len(self._leaves)}.")
        levels = self._build_levels()
        steps: list[MerkleProofStep] = []
        idx = leaf_index
        for level in levels[:-1]:
            if idx % 2 == 0:
                sibling_idx = idx + 1 if idx + 1 < len(level) else idx
                steps.append(MerkleProofStep(sibling_hex=level[sibling_idx].hex(), position="right"))
            else:
                sibling_idx = idx - 1
                steps.append(MerkleProofStep(sibling_hex=level[sibling_idx].hex(), position="left"))
            idx //= 2
        return MerkleProof(
            leaf_hex=self._leaves[leaf_index],
            leaf_index=leaf_index,
            root_hex=levels[-1][0].hex(),
            steps=tuple(steps),
        )


class NullifierRegistry:
    """In-memory nullifier set backed by a CommitmentMerkleTree for double-spend prevention."""

    def __init__(self) -> None:
        self._spent: dict[str, int] = {}
        self._tree = CommitmentMerkleTree()

    @property
    def spent_count(self) -> int:
        return len(self._spent)

    @property
    def root(self) -> str:
        return self._tree.root()

    def is_spent(self, nullifier_hex: str) -> bool:
        normalized = _validate_hex_bytes(nullifier_hex, field_name="nullifier_hex", expected_len=32).hex()
        return normalized in self._spent

    def spend(self, nullifier_hex: str) -> MerkleProof:
        normalized = _validate_hex_bytes(nullifier_hex, field_name="nullifier_hex", expected_len=32).hex()
        if normalized in self._spent:
            raise DoubleSpendError(f"Nullifier already spent: {normalized[:16]}...")
        idx = self._tree.append(normalized)
        self._spent[normalized] = idx
        return self._tree.prove(idx)

    def prove_spent(self, nullifier_hex: str) -> MerkleProof:
        normalized = _validate_hex_bytes(nullifier_hex, field_name="nullifier_hex", expected_len=32).hex()
        if normalized not in self._spent:
            raise KeyError(f"Nullifier not present in registry: {normalized[:16]}...")
        return self._tree.prove(self._spent[normalized])
