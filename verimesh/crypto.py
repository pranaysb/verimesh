"""Real Ed25519 agent identity, canonical signed envelopes & replay protection."""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_json_bytes(obj: Dict[str, Any]) -> bytes:
    """Serialize dict deterministically so signatures are invariant to key order."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def derive_did(public_key_hex: str) -> str:
    """Derive a stable decentralized identifier from an Ed25519 public key."""
    digest = hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:16]
    return f"did:verimesh:{digest}"


@dataclass(frozen=True)
class KeyPair:
    """Ed25519 signing identity owned by a single agent."""

    private_key: Ed25519PrivateKey
    public_key_hex: str
    did: str

    @classmethod
    def generate(cls) -> "KeyPair":
        priv = Ed25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        pub_hex = pub_bytes.hex()
        return cls(private_key=priv, public_key_hex=pub_hex, did=derive_did(pub_hex))

    def sign(self, message_bytes: bytes) -> str:
        return self.private_key.sign(message_bytes).hex()


def verify_signature(public_key_hex: str, message_bytes: bytes, signature_hex: str) -> bool:
    """Verify an Ed25519 signature; returns False on any malformed input or mismatch."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(bytes.fromhex(signature_hex), message_bytes)
        return True
    except (ValueError, InvalidSignature):
        return False


def create_signed_envelope(
    keypair: KeyPair,
    sender_id: str,
    msg_type: str,
    payload: Dict[str, Any],
    nonce: str | None = None,
    timestamp: float | None = None,
) -> Dict[str, Any]:
    """Create a canonical signed message envelope with nonce & timestamp."""
    body = {
        "sender_id": sender_id,
        "sender_did": keypair.did,
        "msg_type": msg_type,
        "nonce": nonce or secrets.token_hex(12),
        "timestamp": round(timestamp if timestamp is not None else time.time(), 3),
        "payload": payload,
    }
    signature = keypair.sign(canonical_json_bytes(body))
    return {"body": body, "signature": signature}


class EnvelopeVerifier:
    """Validates Ed25519 signatures, sender ID/DID binding, freshness, and scoped replay protection."""

    def __init__(self, max_clock_skew_s: float = 300.0):
        self.max_clock_skew_s = max_clock_skew_s
        # (sender_did, nonce) -> expiry_timestamp (automatically pruned to bound memory)
        self._seen_nonces: Dict[Tuple[str, str], float] = {}

    def _prune_expired(self, now: float) -> None:
        expired = [k for k, exp in self._seen_nonces.items() if exp <= now]
        for k in expired:
            del self._seen_nonces[k]

    def verify(
        self,
        envelope: Dict[str, Any],
        registered_pubkey_hex: str,
        expected_did: str,
        expected_sender_id: str | None = None,
        now: float | None = None,
        consume_nonce: bool = True,
    ) -> Tuple[bool, str]:
        if not isinstance(envelope, dict) or "body" not in envelope or "signature" not in envelope:
            return False, "malformed_envelope"

        body = envelope["body"]
        sig = envelope["signature"]
        if not isinstance(body, dict) or not isinstance(sig, str):
            return False, "malformed_envelope_fields"

        # 1. Verify sender ID & DID match registered public key binding
        if expected_sender_id is not None and body.get("sender_id") != expected_sender_id:
            return False, f"sender_id_mismatch(got={body.get('sender_id')},expected={expected_sender_id})"
        if body.get("sender_did") != expected_did:
            return False, f"did_mismatch(got={body.get('sender_did')},expected={expected_did})"

        # 2. Verify freshness (reject booleans, NaN/Inf, and expired clock skew)
        ts = body.get("timestamp")
        current = now if now is not None else time.time()
        if (
            isinstance(ts, bool)
            or not isinstance(ts, (int, float))
            or not math.isfinite(float(ts))
            or abs(current - float(ts)) > self.max_clock_skew_s
        ):
            return False, "stale_or_invalid_timestamp"

        # 3. Verify cryptographic Ed25519 signature over canonical body bytes (strict JSON, no NaN/Inf)
        try:
            canonical = canonical_json_bytes(body)
        except (ValueError, TypeError):
            return False, "non_canonical_or_non_finite_payload"
        if not verify_signature(registered_pubkey_hex, canonical, sig):
            return False, "invalid_ed25519_signature"

        # 4. Prevent replay attacks via DID-scoped nonce uniqueness with bounded expiry pruning
        self._prune_expired(current)
        nonce = body.get("nonce")
        if not isinstance(nonce, str) or len(nonce) < 8:
            return False, "missing_or_weak_nonce"
        nonce_key = (expected_did, nonce)
        if nonce_key in self._seen_nonces:
            return False, f"replay_detected(nonce={nonce[:8]})"
        if consume_nonce:
            self._seen_nonces[nonce_key] = float(ts) + self.max_clock_skew_s

        return True, "ok"
