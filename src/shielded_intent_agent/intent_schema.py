"""NEAR Intents and AnomaPay compatible unsigned-only intent schema and secret guards."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
from typing import Any

FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "private_key",
        "priv_key",
        "privkey",
        "secret_key",
        "signing_key",
        "seed",
        "seed_phrase",
        "mnemonic",
        "bip39",
        "xprv",
        "keystore",
        "passphrase",
        "wallet_secret",
        "raw_signed_tx",
        "signed_transaction",
        "api_key",
        "access_token",
    }
)

_HEX_64_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")
_PEM_PRIV_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_WIF_OR_XPRV_RE = re.compile(r"\b(?:xprv|tprv)[1-9A-HJ-NP-Za-km-z]{20,}\b")


class IntentValidationError(ValueError):
    """Raised when an intent payload violates schema rules."""


class SecretBoundaryError(ValueError):
    """Raised when secret material or signing credentials are detected in an intent."""


class IntentFormat(str, Enum):
    NEAR_INTENTS_1CLICK = "near_intents_1click"
    NEAR_INTENTS_DEFUSE = "near_intents_defuse"
    ANOMAPAY_SHIELDED = "anomapay_shielded"


def _norm_key(key: str) -> str:
    return key.strip().lower().replace("-", "_").replace(" ", "_")


def assert_no_secrets(obj: Any, *, path: str = "$") -> None:
    """Reject any input containing private keys, mnemonics, seeds, or bearer tokens."""
    if isinstance(obj, dict):
        for raw_key, val in obj.items():
            key_str = str(raw_key)
            norm = _norm_key(key_str)
            child_path = f"{path}.{key_str}"
            if norm in FORBIDDEN_SECRET_KEYS:
                raise SecretBoundaryError(
                    f"Unsigned-only boundary violation: forbidden key '{key_str}' at {child_path}."
                )
            if isinstance(val, str):
                if ("key" in norm or "secret" in norm or "seed" in norm) and _HEX_64_RE.match(val.strip()):
                    raise SecretBoundaryError(
                        f"Unsigned-only boundary violation: secret-like hex value at {child_path}."
                    )
            assert_no_secrets(val, path=child_path)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            assert_no_secrets(item, path=f"{path}[{idx}]")
    elif isinstance(obj, str):
        if _PEM_PRIV_RE.search(obj):
            raise SecretBoundaryError(f"Unsigned-only boundary violation: PEM private key at {path}.")
        if _WIF_OR_XPRV_RE.search(obj):
            raise SecretBoundaryError(f"Unsigned-only boundary violation: extended private key at {path}.")
        if _BEARER_RE.search(obj):
            raise SecretBoundaryError(f"Unsigned-only boundary violation: bearer token at {path}.")


def _parse_positive_int_string(value: Any, field_name: str) -> int:
    if isinstance(value, bool):
        raise IntentValidationError(f"{field_name} must be a positive integer string.")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
    else:
        raise IntentValidationError(f"{field_name} must be a positive integer string.")
    if parsed <= 0:
        raise IntentValidationError(f"{field_name} must be strictly greater than 0.")
    return parsed


def _require_non_empty_str(data: dict[str, Any], key: str) -> str:
    val = data.get(key)
    if not isinstance(val, str) or not val.strip():
        raise IntentValidationError(f"Missing or empty required string field: '{key}'.")
    return val.strip()


@dataclass(frozen=True)
class NormalizedIntent:
    """Canonical unsigned intent representation shared across NEAR Intents and AnomaPay."""

    intent_id: str
    intent_format: IntentFormat
    origin_asset: str
    destination_asset: str
    amount_in: int
    min_amount_out: int
    max_slippage_bps: int
    recipient_alias: str
    refund_alias: str
    deposit_type: str
    verifying_contract: str
    privacy_level: str
    deadline_bucket: int
    unsigned_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "intent_format": self.intent_format.value,
            "origin_asset": self.origin_asset,
            "destination_asset": self.destination_asset,
            "amount_in": str(self.amount_in),
            "min_amount_out": str(self.min_amount_out),
            "max_slippage_bps": self.max_slippage_bps,
            "recipient_alias": self.recipient_alias,
            "refund_alias": self.refund_alias,
            "deposit_type": self.deposit_type,
            "verifying_contract": self.verifying_contract,
            "privacy_level": self.privacy_level,
            "deadline_bucket": self.deadline_bucket,
            "unsigned_only": self.unsigned_only,
        }


def _detect_format(payload: dict[str, Any]) -> IntentFormat:
    raw_fmt = str(payload.get("format", "")).strip().lower()
    if raw_fmt == IntentFormat.NEAR_INTENTS_1CLICK.value:
        return IntentFormat.NEAR_INTENTS_1CLICK
    if raw_fmt == IntentFormat.NEAR_INTENTS_DEFUSE.value:
        return IntentFormat.NEAR_INTENTS_DEFUSE
    if raw_fmt == IntentFormat.ANOMAPAY_SHIELDED.value:
        return IntentFormat.ANOMAPAY_SHIELDED
    if "originAsset" in payload and "destinationAsset" in payload:
        return IntentFormat.NEAR_INTENTS_1CLICK
    if "verifying_contract" in payload and "intents" in payload:
        return IntentFormat.NEAR_INTENTS_DEFUSE
    if "shielded_pool" in payload and "asset_in" in payload:
        return IntentFormat.ANOMAPAY_SHIELDED
    raise IntentValidationError(
        "Unrecognized intent format; expected NEAR Intents (1Click or Defuse) or AnomaPay schema."
    )


def _bucket_deadline(raw_deadline: Any, window_seconds: int = 300) -> int:
    from .privacy_guard import bucket_timestamp

    if raw_deadline is None:
        raise IntentValidationError("Missing required field: 'deadline' or 'deadline_bucket'.")
    return bucket_timestamp(raw_deadline, window_seconds=window_seconds)


def _deterministic_alias(value: str, label: str) -> str:
    import hashlib

    digest = hashlib.sha256(f"SIA:ALIAS:v1:{label}:{value}".encode("utf-8")).hexdigest()[:16]
    return f"{label}:{digest}"


def parse_intent(payload: dict[str, Any], *, time_bucket_seconds: int = 300) -> NormalizedIntent:
    """Validate an unsigned intent dict and convert it into ``NormalizedIntent``."""
    if not isinstance(payload, dict):
        raise IntentValidationError("Intent payload must be a JSON object.")
    assert_no_secrets(payload)

    if payload.get("signature") is not None and payload.get("unsigned_only", True):
        raise SecretBoundaryError(
            "Unsigned-only boundary violation: signed payloads are rejected in simulation mode."
        )

    fmt = _detect_format(payload)
    intent_id = str(payload.get("intent_id", "intent-sim-001")).strip()
    if not intent_id:
        raise IntentValidationError("intent_id cannot be empty.")

    max_slippage_bps = int(payload.get("max_slippage_bps", 100))
    if not (0 <= max_slippage_bps <= 5000):
        raise IntentValidationError("max_slippage_bps must be between 0 and 5000.")

    deadline_raw = payload.get("deadline_bucket", payload.get("deadline"))
    deadline_bucket = _bucket_deadline(deadline_raw, window_seconds=time_bucket_seconds)

    if fmt is IntentFormat.NEAR_INTENTS_1CLICK:
        origin_asset = _require_non_empty_str(payload, "originAsset")
        destination_asset = _require_non_empty_str(payload, "destinationAsset")
        amount_in = _parse_positive_int_string(payload.get("amount"), "amount")
        min_amount_out = (
            _parse_positive_int_string(payload["minAmountOut"], "minAmountOut")
            if "minAmountOut" in payload
            else max(1, amount_in * (10000 - max_slippage_bps) // 10000)
        )
        deposit_type = str(payload.get("depositType", "CONFIDENTIAL_INTENTS")).strip().upper()
        if deposit_type not in {"CONFIDENTIAL_INTENTS", "INTENTS", "ORIGIN_CHAIN"}:
            raise IntentValidationError(f"Unsupported NEAR depositType: {deposit_type}")
        recipient = _require_non_empty_str(payload, "recipientAddress")
        refund = _require_non_empty_str(payload, "refundAddress")
        return NormalizedIntent(
            intent_id=intent_id,
            intent_format=fmt,
            origin_asset=origin_asset,
            destination_asset=destination_asset,
            amount_in=amount_in,
            min_amount_out=min_amount_out,
            max_slippage_bps=max_slippage_bps,
            recipient_alias=_deterministic_alias(recipient, "recipient"),
            refund_alias=_deterministic_alias(refund, "refund"),
            deposit_type=deposit_type,
            verifying_contract=str(payload.get("verifying_contract", "intents.near")).strip(),
            privacy_level="confidential",
            deadline_bucket=deadline_bucket,
            unsigned_only=True,
        )

    if fmt is IntentFormat.NEAR_INTENTS_DEFUSE:
        verifying_contract = _require_non_empty_str(payload, "verifying_contract")
        intents_list = payload.get("intents")
        if not isinstance(intents_list, list) or not intents_list:
            raise IntentValidationError("Defuse payload must contain a non-empty 'intents' array.")
        first = intents_list[0]
        if not isinstance(first, dict) or "intent" not in first:
            raise IntentValidationError("Each Defuse intent entry must be an object with an 'intent' field.")
        intent_kind = str(first["intent"]).strip()
        if intent_kind not in {"transfer", "swap", "ft_withdraw", "native_withdraw", "token_diff"}:
            raise IntentValidationError(f"Unsupported Defuse intent action: {intent_kind}")
        if intent_kind == "token_diff":
            diff = first.get("diff", {})
            if not isinstance(diff, dict) or len(diff) < 2:
                raise IntentValidationError("Defuse token_diff requires at least two asset entries.")
            neg = [(k, abs(int(v))) for k, v in diff.items() if int(v) < 0]
            pos = [(k, int(v)) for k, v in diff.items() if int(v) > 0]
            if not neg or not pos:
                raise IntentValidationError("Defuse token_diff must include negative and positive deltas.")
            origin_asset, amount_in = neg[0]
            destination_asset, min_amount_out = pos[0]
        else:
            tokens = first.get("tokens", {})
            if not isinstance(tokens, dict) or not tokens:
                raise IntentValidationError("Defuse intent must contain a non-empty 'tokens' map.")
            origin_asset, raw_amt = next(iter(tokens.items()))
            amount_in = _parse_positive_int_string(raw_amt, "tokens.amount")
            destination_asset = str(first.get("destination_asset", origin_asset)).strip()
            min_amount_out = (
                _parse_positive_int_string(first["min_amount_out"], "min_amount_out")
                if "min_amount_out" in first
                else max(1, amount_in * (10000 - max_slippage_bps) // 10000)
            )
        receiver = str(first.get("receiver_id", payload.get("signer_id", "unsigned.alias"))).strip()
        refund = str(payload.get("signer_id", "unsigned.refund")).strip()
        return NormalizedIntent(
            intent_id=intent_id,
            intent_format=fmt,
            origin_asset=origin_asset,
            destination_asset=destination_asset,
            amount_in=amount_in,
            min_amount_out=min_amount_out,
            max_slippage_bps=max_slippage_bps,
            recipient_alias=_deterministic_alias(receiver, "recipient"),
            refund_alias=_deterministic_alias(refund, "refund"),
            deposit_type="CONFIDENTIAL_INTENTS",
            verifying_contract=verifying_contract,
            privacy_level="confidential",
            deadline_bucket=deadline_bucket,
            unsigned_only=True,
        )

    # ANOMAPAY_SHIELDED
    pool = _require_non_empty_str(payload, "shielded_pool")
    asset_in = _require_non_empty_str(payload, "asset_in")
    asset_out = _require_non_empty_str(payload, "asset_out")
    amount_in = _parse_positive_int_string(payload.get("amount_in"), "amount_in")
    min_amount_out = _parse_positive_int_string(payload.get("min_amount_out"), "min_amount_out")
    recipient = str(payload.get("recipient_commitment", "shielded-recipient")).strip()
    refund = str(payload.get("refund_commitment", "shielded-refund")).strip()
    privacy_level = str(payload.get("privacy_level", "shielded")).strip().lower()
    if privacy_level not in {"shielded", "confidential", "internal"}:
        raise IntentValidationError(f"Unsupported AnomaPay privacy_level: {privacy_level}")
    return NormalizedIntent(
        intent_id=intent_id,
        intent_format=fmt,
        origin_asset=asset_in,
        destination_asset=asset_out,
        amount_in=amount_in,
        min_amount_out=min_amount_out,
        max_slippage_bps=max_slippage_bps,
        recipient_alias=_deterministic_alias(recipient, "recipient"),
        refund_alias=_deterministic_alias(refund, "refund"),
        deposit_type="SHIELDED_POOL",
        verifying_contract=pool,
        privacy_level=privacy_level,
        deadline_bucket=deadline_bucket,
        unsigned_only=True,
    )
