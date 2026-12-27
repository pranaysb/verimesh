"""Core data models for VeriMesh."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class AgentStatus(str, Enum):
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    REVOKED = "REVOKED"


@dataclass
class AgentProfile:
    """Public profile stored in the VeriMesh registry (never contains private keys)."""

    agent_id: str
    did: str
    display_name: str
    owner_id: str
    capabilities: List[str]
    allowed_actions: List[str]
    public_key_hex: str
    status: AgentStatus = AgentStatus.ACTIVE
    stake_balance: float = 100.0
    description: str = ""
    registered_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class TaskContract:
    """Explicit task specification with acceptance rules & escrow stake."""

    task_id: str
    requester_id: str
    capability: str
    required_actions: List[str]
    payload: Dict[str, Any]
    escrow_stake: float = 10.0
    min_trust: float = 0.35
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TaskReceipt:
    """Cryptographically signed proof that two agents genuinely completed a task."""

    receipt_id: str
    task_id: str
    requester_id: str
    worker_id: str
    verifier_id: str
    capability: str
    passed: bool
    quality_score: float  # [0.0, 1.0]
    timestamp: float = field(default_factory=time.time)
    signature_hex: str = ""

    def signing_dict(self) -> Dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "task_id": self.task_id,
            "requester_id": self.requester_id,
            "worker_id": self.worker_id,
            "verifier_id": self.verifier_id,
            "capability": self.capability,
            "passed": self.passed,
            "quality_score": round(self.quality_score, 4),
            "timestamp": round(self.timestamp, 3),
        }

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationResult:
    """Deterministic output verification produced by an independent verifier agent."""

    task_id: str
    worker_id: str
    verifier_id: str
    passed: bool
    quality_score: float  # [0.0, 1.0]
    checks: Dict[str, bool] = field(default_factory=dict)
    issues: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Review:
    """Peer review referencing a real signed TaskReceipt."""

    review_id: str
    reviewer_id: str
    target_id: str
    capability: str
    rating: float  # [0.0, 1.0]
    receipt_id: Optional[str] = None
    comment: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
