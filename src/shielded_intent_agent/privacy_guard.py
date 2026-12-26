"""Zero-PII metadata stripping, fixed 1024-byte padding, and Nym-style mixnet policy guard."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import re
import struct
from typing import Any

DEFAULT_BLOCK_SIZE = 1024
FRAME_MAGIC = b"SIA1"
FRAME_HEADER_FORMAT = ">4sI"
FRAME_HEADER_SIZE = struct.calcsize(FRAME_HEADER_FORMAT)  # 8 bytes

PII_KEY_DENYLIST = frozenset(
    {
        "ip",
        "ip_address",
        "client_ip",
        "remote_addr",
        "x_forwarded_for",
        "x_real_ip",
        "forwarded",
        "user_agent",
        "cookie",
        "set_cookie",
        "authorization",
        "email",
        "email_address",
        "phone",
        "phone_number",
        "device_id",
        "mac_address",
        "hostname",
        "host_name",
        "gps",
        "latitude",
        "longitude",
        "location",
        "session_id",
        "trace_id",
        "request_id",
        "referer",
        "referrer",
        "origin_ip",
        "wallet_fingerprint",
        "browser_fingerprint",
        "fingerprint",
    }
)

TEMPORAL_KEYS = frozenset(
    {
        "timestamp",
        "created_at",
        "submitted_at",
        "updated_at",
        "event_time",
        "ts",
    }
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\s\\\"']|\\)+")
_UNIX_HOME_RE = re.compile(r"(?:/home/|/Users/)[A-Za-z0-9._-]+(?:/[^\s\"']*)?")


class FrameValidationError(ValueError):
    """Raised when a fixed-block padded frame fails structural checks."""


class PolicyViolationError(ValueError):
    """Raised when a mixnet/Nym routing configuration fails privacy requirements."""


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("-", "_").replace(" ", "_")


def bucket_timestamp(value: int | float | str, *, window_seconds: int = 300) -> int:
    """Coarsen a Unix timestamp or ISO-8601 string down to a fixed time bucket."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive.")
    if isinstance(value, (int, float)):
        epoch = int(value)
    elif isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            epoch = int(stripped)
        else:
            iso = stripped[:-1] + "+00:00" if stripped.endswith("Z") else stripped
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            epoch = int(dt.timestamp())
    else:
        raise ValueError(f"Unsupported timestamp value type: {type(value).__name__}")
    return (epoch // window_seconds) * window_seconds


def _scrub_string(value: str) -> tuple[str, int]:
    redactions = 0
    for pattern, token in (
        (_EMAIL_RE, "[REDACTED_EMAIL]"),
        (_IPV4_RE, "[REDACTED_IP]"),
        (_IPV6_RE, "[REDACTED_IP6]"),
        (_WIN_PATH_RE, "[REDACTED_PATH]"),
        (_UNIX_HOME_RE, "[REDACTED_PATH]"),
    ):
        value, count = pattern.subn(token, value)
        redactions += count
    return value, redactions


def sanitize_metadata(
    obj: Any,
    *,
    time_bucket_seconds: int = 300,
) -> tuple[Any, dict[str, Any]]:
    """Recursively remove PII keys, scrub inline PII strings, and coarsen timestamps.

    Returns ``(sanitized_obj, report)``.
    """
    removed_keys: list[str] = []
    bucketed_keys: list[str] = []
    inline_redactions = 0

    def _walk(node: Any) -> Any:
        nonlocal inline_redactions
        if isinstance(node, dict):
            cleaned: dict[str, Any] = {}
            for raw_key, raw_val in node.items():
                key_str = str(raw_key)
                norm = _normalize_key(key_str)
                if norm in PII_KEY_DENYLIST:
                    removed_keys.append(key_str)
                    continue
                if norm in TEMPORAL_KEYS and raw_val is not None:
                    try:
                        cleaned[key_str] = bucket_timestamp(raw_val, window_seconds=time_bucket_seconds)
                        bucketed_keys.append(key_str)
                        continue
                    except ValueError:
                        removed_keys.append(key_str)
                        continue
                cleaned[key_str] = _walk(raw_val)
            return cleaned
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, tuple):
            return [_walk(item) for item in node]
        if isinstance(node, str):
            scrubbed, count = _scrub_string(node)
            inline_redactions += count
            return scrubbed
        return node

    sanitized = _walk(obj)
    report = {
        "removed_keys": sorted(set(removed_keys)),
        "bucketed_temporal_keys": sorted(set(bucketed_keys)),
        "inline_redactions": inline_redactions,
        "time_bucket_seconds": time_bucket_seconds,
    }
    return sanitized, report


def _deterministic_pad_bytes(length: int, pad_seed: bytes) -> bytes:
    if length <= 0:
        return b""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            pad_seed,
            b"SIA:PAD:v1:" + struct.pack(">I", counter),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def pad_frame(
    payload: bytes,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    pad_seed: bytes | None = None,
) -> bytes:
    """Frame and deterministically pad ``payload`` to an exact multiple of ``block_size``.

    Frame layout: ``b"SIA1" || uint32_be(len(payload)) || payload || padding``.
    For payloads <= 1016 bytes with ``block_size=1024``, the output is always 1024 bytes.
    """
    if not isinstance(payload, (bytes, bytearray)):
        raise FrameValidationError("payload must be bytes.")
    if block_size <= FRAME_HEADER_SIZE or block_size % 16 != 0:
        raise FrameValidationError("block_size must be a multiple of 16 greater than header size.")
    raw = bytes(payload)
    total_min = FRAME_HEADER_SIZE + len(raw)
    remainder = total_min % block_size
    pad_len = 0 if remainder == 0 else block_size - remainder
    header = struct.pack(FRAME_HEADER_FORMAT, FRAME_MAGIC, len(raw))
    seed = pad_seed if pad_seed is not None else hashlib.sha256(b"SIA:DEFAULT_PAD:" + header + raw).digest()
    padding = _deterministic_pad_bytes(pad_len, seed)
    frame = header + raw + padding
    if len(frame) % block_size != 0:
        raise FrameValidationError("Internal alignment error.")
    return frame


def unpad_frame(frame: bytes, *, block_size: int = DEFAULT_BLOCK_SIZE) -> bytes:
    """Validate and recover the exact payload from a fixed-block padded frame."""
    if not isinstance(frame, (bytes, bytearray)):
        raise FrameValidationError("frame must be bytes.")
    raw = bytes(frame)
    if len(raw) < block_size or len(raw) % block_size != 0:
        raise FrameValidationError(
            f"Frame length {len(raw)} must be a non-zero multiple of {block_size} bytes."
        )
    magic, payload_len = struct.unpack(FRAME_HEADER_FORMAT, raw[:FRAME_HEADER_SIZE])
    if magic != FRAME_MAGIC:
        raise FrameValidationError("Invalid frame magic header.")
    if FRAME_HEADER_SIZE + payload_len > len(raw):
        raise FrameValidationError("Declared payload length exceeds frame size.")
    if len(raw) - (FRAME_HEADER_SIZE + payload_len) >= block_size:
        raise FrameValidationError("Frame contains excessive redundant padding blocks.")
    return raw[FRAME_HEADER_SIZE : FRAME_HEADER_SIZE + payload_len]


@dataclass(frozen=True)
class MixnetHop:
    """Descriptor of a single mixnet node layer."""

    layer: str  # "entry_gateway", "mix_1", "mix_2", "mix_3", "exit_gateway"
    node_id: str
    operator_id: str
    asn_group: str

    def to_dict(self) -> dict[str, str]:
        return {
            "layer": self.layer,
            "node_id": self.node_id,
            "operator_id": self.operator_id,
            "asn_group": self.asn_group,
        }


@dataclass(frozen=True)
class NymRoutingPolicy:
    """Network-layer privacy policy aligned with Nym-style mixnet routing."""

    min_mix_hops: int = 3
    fixed_packet_size_bytes: int = DEFAULT_BLOCK_SIZE
    cover_traffic_enabled: bool = True
    strip_clearnet_headers: bool = True
    min_mean_delay_ms: int = 50
    require_distinct_operators: bool = True
    require_distinct_asn_groups: bool = True

    def validate_hops(self, hops: tuple[MixnetHop, ...]) -> None:
        if self.fixed_packet_size_bytes != DEFAULT_BLOCK_SIZE:
            raise PolicyViolationError(
                f"Mixnet packet size must equal {DEFAULT_BLOCK_SIZE} bytes."
            )
        if not self.cover_traffic_enabled:
            raise PolicyViolationError("Cover traffic must remain enabled for mixnet policy.")
        if not self.strip_clearnet_headers:
            raise PolicyViolationError("Clearnet header stripping must remain enabled.")
        if self.min_mean_delay_ms < 50:
            raise PolicyViolationError("Mean mix delay must be >= 50 ms to resist timing correlation.")
        mix_hops = [h for h in hops if h.layer.startswith("mix_")]
        if len(mix_hops) < self.min_mix_hops:
            raise PolicyViolationError(
                f"Expected at least {self.min_mix_hops} mix hops, got {len(mix_hops)}."
            )
        node_ids = [h.node_id for h in hops]
        if len(set(node_ids)) != len(node_ids):
            raise PolicyViolationError("Route contains duplicate node identifiers.")
        if self.require_distinct_operators:
            ops = [h.operator_id for h in hops]
            if len(set(ops)) != len(ops):
                raise PolicyViolationError("Route violates operator diversity requirement.")
        if self.require_distinct_asn_groups:
            asns = [h.asn_group for h in hops]
            if len(set(asns)) != len(asns):
                raise PolicyViolationError("Route violates ASN/subnet diversity requirement.")


@dataclass(frozen=True)
class MixnetEnvelopePlan:
    """Offline Sphinx-inspired layered routing plan for a 1024-byte padded frame."""

    route_id: str
    packet_size_bytes: int
    frame_count: int
    hop_count: int
    hops: tuple[MixnetHop, ...]
    layered_header_tags: tuple[str, ...]
    cover_traffic_ratio: float
    mean_delay_ms: int
    clearnet_headers_stripped: bool
    simulation_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "route_id": self.route_id,
            "packet_size_bytes": self.packet_size_bytes,
            "frame_count": self.frame_count,
            "hop_count": self.hop_count,
            "hops": [h.to_dict() for h in self.hops],
            "layered_header_tags": list(self.layered_header_tags),
            "cover_traffic_ratio": self.cover_traffic_ratio,
            "mean_delay_ms": self.mean_delay_ms,
            "clearnet_headers_stripped": self.clearnet_headers_stripped,
            "simulation_only": self.simulation_only,
        }


def default_simulated_mixnet_hops() -> tuple[MixnetHop, ...]:
    """Deterministic offline topology for policy verification (no live network calls)."""
    return (
        MixnetHop("entry_gateway", "gw-entry-alpha", "op-entry-a", "asn-group-1"),
        MixnetHop("mix_1", "mix-l1-boreal", "op-mix-b", "asn-group-2"),
        MixnetHop("mix_2", "mix-l2-cygnus", "op-mix-c", "asn-group-3"),
        MixnetHop("mix_3", "mix-l3-dorado", "op-mix-d", "asn-group-4"),
        MixnetHop("exit_gateway", "gw-exit-vega", "op-exit-e", "asn-group-5"),
    )


def build_mixnet_envelope_plan(
    frame: bytes,
    *,
    policy: NymRoutingPolicy | None = None,
    hops: tuple[MixnetHop, ...] | None = None,
    cover_traffic_ratio: float = 0.25,
) -> MixnetEnvelopePlan:
    """Validate a padded frame and compute a layered Sphinx-inspired offline routing plan."""
    active_policy = policy or NymRoutingPolicy()
    active_hops = hops or default_simulated_mixnet_hops()
    active_policy.validate_hops(active_hops)
    if len(frame) < DEFAULT_BLOCK_SIZE or len(frame) % DEFAULT_BLOCK_SIZE != 0:
        raise FrameValidationError(
            f"Envelope frame must be a non-zero multiple of {DEFAULT_BLOCK_SIZE} bytes."
        )
    if not (0.1 <= cover_traffic_ratio <= 2.0):
        raise PolicyViolationError("cover_traffic_ratio must be in [0.1, 2.0].")

    # Build peel-order layered HMAC/SHA-256 routing tags (structural simulation only).
    acc = hashlib.sha256(b"SIA:SPHINX_PLAN:v1:" + frame).digest()
    tags: list[str] = []
    for hop in reversed(active_hops):
        acc = hashlib.sha256(
            b"SIA:HOP_LAYER:v1:" + hop.layer.encode("utf-8") + b":" + hop.node_id.encode("utf-8") + b":" + acc
        ).digest()
        tags.append(acc.hex())
    layered_tags = tuple(reversed(tags))
    route_id = hashlib.sha256("|".join(h.node_id for h in active_hops).encode("utf-8")).hexdigest()[:24]

    return MixnetEnvelopePlan(
        route_id=route_id,
        packet_size_bytes=DEFAULT_BLOCK_SIZE,
        frame_count=len(frame) // DEFAULT_BLOCK_SIZE,
        hop_count=len(active_hops),
        hops=active_hops,
        layered_header_tags=layered_tags,
        cover_traffic_ratio=cover_traffic_ratio,
        mean_delay_ms=active_policy.min_mean_delay_ms,
        clearnet_headers_stripped=active_policy.strip_clearnet_headers,
        simulation_only=True,
    )
