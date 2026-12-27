"""Tamper-evident SHA-256 hash-chained audit ledger for full human oversight."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Tuple


GENESIS_HASH = "0" * 64


@dataclass
class LedgerEntry:
    seq: int
    timestamp: float
    event_type: str
    actor_id: str
    summary: str
    details: Dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AuditLedger:
    """Append-only hash-chained event log supporting live integrity verification."""

    def __init__(self) -> None:
        self._entries: List[LedgerEntry] = []
        self._lock = threading.RLock()

    @staticmethod
    def _compute_hash(
        seq: int,
        timestamp: float,
        event_type: str,
        actor_id: str,
        summary: str,
        details: Dict[str, Any],
        prev_hash: str,
    ) -> str:
        payload = json.dumps(
            {
                "seq": seq,
                "timestamp": timestamp,
                "event_type": event_type,
                "actor_id": actor_id,
                "summary": summary,
                "details": details,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def append(
        self,
        event_type: str,
        actor_id: str,
        summary: str,
        details: Dict[str, Any] | None = None,
    ) -> LedgerEntry:
        with self._lock:
            seq = len(self._entries)
            ts = round(time.time(), 4)
            prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
            clean_details = json.loads(json.dumps(details or {}))
            ehash = self._compute_hash(seq, ts, event_type, actor_id, summary, clean_details, prev_hash)
            entry = LedgerEntry(
                seq=seq,
                timestamp=ts,
                event_type=event_type,
                actor_id=actor_id,
                summary=summary,
                details=clean_details,
                prev_hash=prev_hash,
                entry_hash=ehash,
            )
            self._entries.append(entry)
            return entry

    def verify_integrity(self) -> Tuple[bool, str]:
        """Recompute every SHA-256 link in the chain to detect any tampering."""
        with self._lock:
            expected_prev = GENESIS_HASH
            for idx, entry in enumerate(self._entries):
                if entry.seq != idx:
                    return False, f"seq_mismatch_at_index_{idx}(got={entry.seq})"
                if entry.prev_hash != expected_prev:
                    return False, f"broken_chain_at_seq_{entry.seq}"
                recomputed = self._compute_hash(
                    entry.seq,
                    entry.timestamp,
                    entry.event_type,
                    entry.actor_id,
                    entry.summary,
                    entry.details,
                    entry.prev_hash,
                )
                if entry.entry_hash != recomputed:
                    return False, f"hash_mismatch_at_seq_{entry.seq}"
                expected_prev = entry.entry_hash
            return True, f"verified_{len(self._entries)}_entries"

    @property
    def entries(self) -> List[LedgerEntry]:
        return list(self._entries)

    def to_list(self) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in self._entries]
