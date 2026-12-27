"""One-command CLI demo for VeriMesh: 3-agent collaboration, 3 attacks & audit proof.

Run:
    python3 demo.py
"""

from __future__ import annotations

import json

from verimesh.attacks import (
    run_attack_bad_work,
    run_attack_cross_owner_collusion,
    run_attack_impersonation,
    run_attack_sybil_fake_reviews,
)
from verimesh.network import build_default_network


def _hr(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def main() -> None:
    net = build_default_network()

    _hr("1. REGISTERED AGENT PROFILES (Ed25519 DIDs + Scoped Permissions)")
    for p in net.registry.values():
        scores = net.trust.get_all_scores(p.agent_id, p.capabilities)
        print(
            f"  {p.agent_id:<7} | {p.did} | owner={p.owner_id:<17} | "
            f"caps={p.capabilities} | perms={p.allowed_actions} | trust={scores}"
        )

    _hr("2. THREE-AGENT COLLABORATIVE TASK (Autonomous Discovery + Verification)")
    collab = net.run_collaborative_lesson_task(topic="photosynthesis")
    print(f"  Task ID:       {collab['task_id']}")
    print(f"  Flow:          {collab['research_agent']} -> {collab['author_agent']} -> {collab['verifier_agent']} (independent owner!)")
    print(f"  Verified:      passed={collab['verification']['passed']} quality={collab['verification']['quality_score']}")
    print(f"  Lesson Title:  {collab['lesson']['title']}")
    print(f"  Citations:     {collab['lesson']['citations']}")
    print(f"  Quiz Items:    {len(collab['lesson']['quiz'])}")
    print(f"  Author Trust:  {collab['reputation_update']['before']:.4f} -> {collab['reputation_update']['after']:.4f}")
    print(f"  Peer Review:   {collab['review_outcome']['reason']} (weight={collab['review_outcome']['weight']})")

    _hr("3. ADVERSARIAL ATTACK SUITE (3 REQUIRED + HARD-MODE CROSS-OWNER COLLUSION)")
    for fn in (
        run_attack_impersonation,
        run_attack_sybil_fake_reviews,
        run_attack_cross_owner_collusion,
        run_attack_bad_work,
    ):
        res = fn(net)
        print(f"\n  [{ 'BLOCKED' if res['blocked'] else 'EXPOSED' }] {res['title']}")
        print(f"    Tried:      {res['what_attacker_tried']}")
        print(f"    Checks:     {json.dumps(res['checks'])}")
        print(f"    Reputation: {json.dumps(res['reputation_impact'])}")
        print(f"    Limit:      {res['honest_limit']}")

    _hr("4. HUMAN CONTROL (Emergency Kill Switch)")
    net.trigger_emergency_kill_switch(True)
    stopped = net.run_collaborative_lesson_task(topic="photosynthesis")
    print(f"  After KILL SWITCH -> task blocked: {stopped}")
    net.resume_all_agents()
    print("  After RESUME ALL  -> active agents restored.")

    _hr("5. TAMPER-EVIDENT SHA-256 AUDIT LEDGER INTEGRITY")
    ok, msg = net.ledger.verify_integrity()
    print(f"  Before tamper check: ok={ok} ({msg})")
    original_summary = net.ledger._entries[1].summary
    net.ledger._entries[1].summary = "TAMPERED LOG ENTRY"
    ok_bad, msg_bad = net.ledger.verify_integrity()
    print(f"  After simulated tamper: ok={ok_bad} ({msg_bad})")
    net.ledger._entries[1].summary = original_summary
    print("\nAll checks complete! Launch interactive UI with:\n  python3 -m uvicorn server:app --reload --port 8080\n")


if __name__ == "__main__":
    main()
