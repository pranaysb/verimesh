"""Capability-scoped, time-decaying, Sybil-resistant trust & reputation engine.

Defenses built in:
1. Capability scoping (Bonus #1): trust earned in `curriculum_research` does NOT
   let an agent win `fact_verification` tasks.
2. Time decay: idle trust gently drifts back toward neutral prior (0.50).
3. Sybil fake-review defenses (3 layers):
   - No self-reviews allowed (same agent_id OR same owner_id blocked for full weight).
   - Task-receipt gating: reviews MUST reference a genuine signed TaskReceipt.
   - Owner-cluster cap (1 / sqrt(cluster_size)) + pairwise collusion decay (0.5^k)
     + burst-review anomaly flagging!
4. Asymmetric bad-work slashing: passing adds gently, failing slashes 3x steeper
   and forfeits escrow stake so cheating is strictly negative expected value.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from typing import Dict, List, Set, Tuple

from .crypto import canonical_json_bytes, verify_signature
from .models import AgentProfile, Review, TaskReceipt


class TrustEngine:
    PRIOR = 0.50
    HALF_LIFE_DAYS = 30.0
    POS_GAIN = 0.08
    NEG_SLASH = 0.24  # 3x asymmetric penalty!
    REVIEW_STEP = 0.09
    BURST_WINDOW_S = 60.0
    BURST_THRESHOLD = 4

    def __init__(self) -> None:
        # (agent_id, capability) -> (score, last_updated_ts)
        self._scores: Dict[Tuple[str, str], Tuple[float, float]] = {}
        # (agent_id, capability) -> (wins, total)
        self._stats: Dict[Tuple[str, str], List[int]] = defaultdict(lambda: [0, 0])
        # Track used receipt IDs so a receipt cannot be reviewed twice
        self._reviewed_receipts: Set[str] = set()
        # (reviewer_id, target_id) -> review count for collusion decay
        self._pair_counts: Dict[Tuple[str, str], int] = defaultdict(int)
        # target_id -> list of recent review timestamps for burst anomaly detection
        self._recent_reviews: Dict[str, List[float]] = defaultdict(list)

    def get_score(self, agent_id: str, capability: str, now: float | None = None) -> float:
        key = (agent_id, capability)
        if key not in self._scores:
            return self.PRIOR
        score, updated = self._scores[key]
        current = now if now is not None else time.time()
        elapsed_days = max(0.0, (current - updated) / 86400.0)
        decay = 0.5 ** (elapsed_days / self.HALF_LIFE_DAYS)
        return round(self.PRIOR + (score - self.PRIOR) * decay, 4)

    def get_reliability(self, agent_id: str, capability: str) -> float:
        wins, total = self._stats[(agent_id, capability)]
        # Laplace smoothing so new agents start neutral
        return round((wins + 1) / (total + 2), 4)

    def get_all_scores(self, agent_id: str, capabilities: List[str]) -> Dict[str, float]:
        return {cap: self.get_score(agent_id, cap) for cap in capabilities}

    def record_task_outcome(
        self,
        agent: AgentProfile,
        capability: str,
        passed: bool,
        quality_score: float,
        escrow_stake: float,
        verifier_trust: float = 0.8,
        now: float | None = None,
    ) -> Dict[str, float]:
        if (
            isinstance(quality_score, bool)
            or not isinstance(quality_score, (int, float))
            or not math.isfinite(float(quality_score))
            or not (0.0 <= float(quality_score) <= 1.0)
        ):
            raise ValueError(f"quality_score must be a finite float in [0.0, 1.0], got {quality_score!r}")
        current = now if now is not None else time.time()
        before = self.get_score(agent.agent_id, capability, now=current)
        if passed:
            delta = self.POS_GAIN * max(0.4, quality_score) * max(0.5, verifier_trust)
            after = min(0.99, before + delta)
            stake_delta = 0.0
            self._stats[(agent.agent_id, capability)][0] += 1
        else:
            # Steep asymmetric slash + forfeit escrow stake
            delta = -self.NEG_SLASH * max(0.5, verifier_trust)
            after = max(0.01, before + delta)
            stake_delta = -min(agent.stake_balance, escrow_stake)
            agent.stake_balance = round(agent.stake_balance + stake_delta, 2)

        self._stats[(agent.agent_id, capability)][1] += 1
        self._scores[(agent.agent_id, capability)] = (after, current)
        return {
            "before": round(before, 4),
            "after": round(after, 4),
            "delta": round(after - before, 4),
            "stake_delta": round(stake_delta, 2),
        }

    def submit_review(
        self,
        review: Review,
        reviewer: AgentProfile,
        target: AgentProfile,
        receipts: Dict[str, TaskReceipt],
        all_agents: Dict[str, AgentProfile],
        now: float | None = None,
    ) -> Dict[str, object]:
        """Apply a Sybil-resistant peer review and return exact weighting diagnostics."""
        current = now if now is not None else time.time()
        before = self.get_score(target.agent_id, review.capability, now=current)

        # Reject non-finite or out-of-range ratings (prevents NaN -> 1.0 coercion exploit!)
        if (
            isinstance(review.rating, bool)
            or not isinstance(review.rating, (int, float))
            or not math.isfinite(float(review.rating))
            or not (0.0 <= float(review.rating) <= 1.0)
        ):
            return {
                "accepted": False,
                "reason": "invalid_review_rating",
                "before": before,
                "after": before,
                "weight": 0.0,
            }

        # Layer 1: Block direct self-reviews
        if review.reviewer_id == review.target_id:
            return {"accepted": False, "reason": "self_review_forbidden", "before": before, "after": before, "weight": 0.0}

        # Layer 2: Block same-owner sockpuppet reviews (direct Sybil defense!)
        if reviewer.owner_id == target.owner_id:
            return {
                "accepted": False,
                "reason": f"same_owner_sybil_blocked(owner={reviewer.owner_id})",
                "before": before,
                "after": before,
                "weight": 0.0,
            }

        # Layer 3: Task-receipt gating (existence, cryptographic signature, parties, capability & outcome)
        if not review.receipt_id or review.receipt_id not in receipts:
            return {
                "accepted": False,
                "reason": "missing_signed_task_receipt",
                "before": before,
                "after": before,
                "weight": 0.0,
            }
        receipt = receipts[review.receipt_id]
        verifier_profile = all_agents.get(receipt.verifier_id)
        if not verifier_profile or not verify_signature(
            verifier_profile.public_key_hex,
            canonical_json_bytes(receipt.signing_dict()),
            receipt.signature_hex,
        ):
            return {
                "accepted": False,
                "reason": "invalid_receipt_signature",
                "before": before,
                "after": before,
                "weight": 0.0,
            }
        if receipt.worker_id != review.target_id or receipt.requester_id != review.reviewer_id:
            return {
                "accepted": False,
                "reason": "receipt_parties_mismatch",
                "before": before,
                "after": before,
                "weight": 0.0,
            }
        if receipt.capability != review.capability:
            return {
                "accepted": False,
                "reason": "receipt_capability_mismatch",
                "before": before,
                "after": before,
                "weight": 0.0,
            }
        if not receipt.passed and review.rating > 0.5:
            return {
                "accepted": False,
                "reason": "cannot_praise_failed_task",
                "before": before,
                "after": before,
                "weight": 0.0,
            }
        if review.receipt_id in self._reviewed_receipts:
            return {
                "accepted": False,
                "reason": "receipt_already_reviewed",
                "before": before,
                "after": before,
                "weight": 0.0,
            }

        # Layer 4: Owner-cluster weighting (1 / sqrt(cluster_size))
        cluster_size = sum(1 for a in all_agents.values() if a.owner_id == reviewer.owner_id)
        cluster_weight = 1.0 / math.sqrt(max(1, cluster_size))

        # Layer 5: Pairwise collusion exponential decay (0.5^k)
        pair_key = (review.reviewer_id, review.target_id)
        prev_pairs = self._pair_counts[pair_key]
        collusion_weight = 0.5 ** prev_pairs

        # Layer 6: Burst review anomaly detection
        ts_list = [t for t in self._recent_reviews[target.agent_id] if current - t <= self.BURST_WINDOW_S]
        ts_list.append(current)
        self._recent_reviews[target.agent_id] = ts_list
        burst_flag = len(ts_list) >= self.BURST_THRESHOLD
        burst_penalty = 0.25 if burst_flag else 1.0

        # Weight opinion by reviewer's actual track record (max declared capability, fallback PRIOR)
        if reviewer.capabilities:
            reviewer_trust = max(self.get_score(reviewer.agent_id, cap, now=current) for cap in reviewer.capabilities)
        else:
            reviewer_trust = self.PRIOR
        effective_weight = round(cluster_weight * collusion_weight * burst_penalty * reviewer_trust, 4)

        rating_centered = max(0.0, min(1.0, review.rating)) - 0.5  # [-0.5, +0.5]
        delta = rating_centered * 2.0 * self.REVIEW_STEP * effective_weight
        after = max(0.01, min(0.99, before + delta))

        self._scores[(target.agent_id, review.capability)] = (after, current)
        self._reviewed_receipts.add(review.receipt_id)
        self._pair_counts[pair_key] += 1

        return {
            "accepted": True,
            "reason": "burst_dampened" if burst_flag else "accepted",
            "before": round(before, 4),
            "after": round(after, 4),
            "delta": round(after - before, 4),
            "weight": effective_weight,
            "cluster_size": cluster_size,
            "cluster_weight": round(cluster_weight, 4),
            "collusion_weight": round(collusion_weight, 4),
            "burst_flagged": burst_flag,
        }
