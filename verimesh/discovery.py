"""Autonomous capability-based partner discovery engine."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from .models import AgentProfile, AgentStatus
from .trust import TrustEngine


def discover_partner(
    agents: Dict[str, AgentProfile],
    trust_engine: TrustEngine,
    capability: str,
    required_actions: List[str],
    exclude_ids: Optional[Set[str]] = None,
    exclude_owners: Optional[Set[str]] = None,
    min_trust: float = 0.35,
    min_stake: float = 0.0,
) -> Tuple[Optional[AgentProfile], List[Dict[str, Any]]]:
    """Select the highest-utility eligible partner without manual human picking.

    Returns:
        (chosen_agent_or_none, ranked_candidates_with_explanation)
    """
    ex_ids = exclude_ids or set()
    ex_owners = exclude_owners or set()
    req_set = set(required_actions)

    scored: List[Tuple[float, AgentProfile, Dict[str, Any]]] = []
    rejected: List[Dict[str, Any]] = []

    for agent in agents.values():
        if agent.agent_id in ex_ids:
            continue
        if agent.owner_id in ex_owners:
            rejected.append({"agent_id": agent.agent_id, "eligible": False, "reason": "same_owner_independence_rule"})
            continue
        if agent.status != AgentStatus.ACTIVE:
            rejected.append({"agent_id": agent.agent_id, "eligible": False, "reason": f"status_{agent.status.value.lower()}"})
            continue
        if capability not in agent.capabilities:
            continue
        if not req_set.issubset(set(agent.allowed_actions)):
            missing = sorted(req_set - set(agent.allowed_actions))
            rejected.append({"agent_id": agent.agent_id, "eligible": False, "reason": f"missing_permissions({missing})"})
            continue
        if agent.stake_balance < min_stake:
            rejected.append({"agent_id": agent.agent_id, "eligible": False, "reason": f"insufficient_stake({agent.stake_balance})"})
            continue

        cap_trust = trust_engine.get_score(agent.agent_id, capability)
        if cap_trust < min_trust:
            rejected.append({"agent_id": agent.agent_id, "eligible": False, "reason": f"trust_below_threshold({cap_trust:.3f}<{min_trust:.2f})"})
            continue

        reliability = trust_engine.get_reliability(agent.agent_id, capability)
        stake_norm = min(1.0, agent.stake_balance / 100.0)
        utility = round(0.65 * cap_trust + 0.25 * reliability + 0.10 * stake_norm, 4)

        entry = {
            "agent_id": agent.agent_id,
            "owner_id": agent.owner_id,
            "eligible": True,
            "utility": utility,
            "capability_trust": cap_trust,
            "reliability": reliability,
            "stake_balance": agent.stake_balance,
            "reason": "eligible",
        }
        scored.append((utility, agent, entry))

    scored.sort(key=lambda x: (-x[0], x[1].agent_id))
    candidates = [item[2] for item in scored] + rejected
    if not scored:
        return None, candidates
    return scored[0][1], candidates
