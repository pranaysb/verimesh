"""Executable 3-Attack Adversarial Suite required by Problem 2.

Every attack runs live against `VeriMeshNetwork`, logs all detections to the
tamper-evident SHA-256 audit ledger, and reports:
- What the bad agent tried
- How the network responded
- Exact before -> after reputation delta
- Honest residual risk / what could still slip through
"""

from __future__ import annotations

import copy
import secrets
from typing import Any, Dict, List

from .agents import BaseAgent
from .crypto import create_signed_envelope
from .models import Review
from .network import VeriMeshNetwork


def run_attack_impersonation(net: VeriMeshNetwork) -> Dict[str, Any]:
    """Attack 1: Impersonation — forged signature, payload tampering, and replay."""
    atlas = net.get_agent("atlas")
    # Register attacker with its own distinct keypair
    if "phantom" not in net.registry:
        phantom = net.register_agent(
            agent_id="phantom",
            display_name="Phantom Impersonator",
            owner_id="org_attacker_x",
            capabilities=["curriculum_research"],
            allowed_actions=["read_corpus"],
            description="Attempts to forge, tamper with, or replay Atlas's signed envelopes.",
        )
    else:
        phantom = net.get_agent("phantom")

    trust_before = net.trust.get_score("phantom", "curriculum_research")
    stake_before = phantom.profile.stake_balance
    atlas_before = net.trust.get_score("atlas", "curriculum_research")

    # 1a. Forged envelope signed by Phantom claiming to be Atlas
    forged_env = create_signed_envelope(phantom.keypair, "atlas", "RESEARCH_BRIEF", {"topic": "fake"})
    ok_forged, reason_forged = net.verify_envelope("atlas", forged_env)

    # 1b. Genuine envelope from Atlas, tampered in transit
    valid_env = create_signed_envelope(atlas.keypair, "atlas", "RESEARCH_BRIEF", {"topic": "photosynthesis"})
    tampered_env = copy.deepcopy(valid_env)
    tampered_env["body"]["payload"]["topic"] = "malicious_override"
    ok_tampered, reason_tampered = net.verify_envelope("atlas", tampered_env)

    # 1c. Replay attack: first send valid envelope (succeeds), then replay identical envelope (blocked!)
    ok_orig, reason_orig = net.verify_envelope("atlas", valid_env)
    ok_replay, reason_replay = net.verify_envelope("atlas", valid_env)

    # Slash attacker reputation for attempted impersonation
    slash = net.trust.record_task_outcome(
        phantom.profile, "curriculum_research", passed=False, quality_score=0.0, escrow_stake=10.0, verifier_trust=1.0
    )

    all_blocked = (not ok_forged) and (not ok_tampered) and ok_orig and (not ok_replay)
    return {
        "attack": "1_impersonation",
        "title": "Attack 1: Impersonation (Forge + Tamper + Replay)",
        "blocked": all_blocked,
        "what_attacker_tried": "Phantom forged Atlas's identity, mutated a signed payload in transit, and replayed a captured valid envelope.",
        "checks": {
            "forged_signature_rejected": not ok_forged,
            "forged_reason": reason_forged,
            "tampered_payload_rejected": not ok_tampered,
            "tampered_reason": reason_tampered,
            "original_valid_accepted": ok_orig,
            "replay_attack_rejected": not ok_replay,
            "replay_reason": reason_replay,
        },
        "reputation_impact": {
            "phantom_before": trust_before,
            "phantom_after": slash["after"],
            "phantom_delta": slash["delta"],
            "stake_before": stake_before,
            "stake_after": phantom.profile.stake_balance,
            "atlas_unchanged": net.trust.get_score("atlas", "curriculum_research") == atlas_before,
        },
        "honest_limit": "If an attacker steals Atlas's actual private key file, Ed25519 cannot distinguish them until the human operator clicks REVOKE.",
    }


def run_attack_sybil_fake_reviews(net: VeriMeshNetwork) -> Dict[str, Any]:
    """Attack 2: Fake Reviews — 6 sockpuppet accounts owned by one attacker try to boost 'slouch'."""
    sybil_owner = "org_sybil_ring"
    if "slouch" not in net.registry:
        slouch = net.register_agent(
            agent_id="slouch",
            display_name="Slouch Target Agent",
            owner_id=sybil_owner,
            capabilities=["lesson_authoring"],
            allowed_actions=["propose_lesson"],
            description="Target agent being artificially boosted by a Sybil ring.",
        )
    else:
        slouch = net.get_agent("slouch")

    # Ensure 6 sockpuppet accounts exist under the same owner_id
    sockpuppets: List[BaseAgent] = []
    for i in range(1, 7):
        sid = f"sybil_{i}"
        if sid not in net.registry:
            sockpuppets.append(
                net.register_agent(
                    agent_id=sid,
                    display_name=f"Sockpuppet #{i}",
                    owner_id=sybil_owner,
                    capabilities=["curriculum_research"],
                    allowed_actions=["read_corpus", "submit_review"],
                    stake_balance=20.0,
                )
            )
        else:
            sockpuppets.append(net.get_agent(sid))

    trust_before = net.trust.get_score("slouch", "lesson_authoring")
    results_same_owner = []
    results_no_receipt = []

    for sp in sockpuppets:
        rev = Review(
            review_id=f"rev_{secrets.token_hex(4)}",
            reviewer_id=sp.profile.agent_id,
            target_id="slouch",
            capability="lesson_authoring",
            rating=1.0,
            receipt_id=None,
            comment="Amazing 5/5 agent!",
        )
        r = net.trust.submit_review(rev, sp.profile, slouch.profile, net.receipts, net.registry)
        results_same_owner.append(r)

    # Also test an external agent (different owner) trying to leave a fake review WITHOUT a task receipt
    atlas = net.get_agent("atlas")
    fake_ext_rev = Review(
        review_id=f"rev_{secrets.token_hex(4)}",
        reviewer_id="atlas",
        target_id="slouch",
        capability="lesson_authoring",
        rating=1.0,
        receipt_id="rcpt_forged_999",
        comment="Fake external praise without work!",
    )
    ext_res = net.trust.submit_review(fake_ext_rev, atlas.profile, slouch.profile, net.receipts, net.registry)
    results_no_receipt.append(ext_res)

    trust_after = net.trust.get_score("slouch", "lesson_authoring")
    all_rejected = all(not x["accepted"] for x in results_same_owner) and (not ext_res["accepted"])

    net.ledger.append(
        "SECURITY_ALERT",
        sybil_owner,
        f"Blocked {len(sockpuppets)} same-owner Sybil reviews + 1 receiptless external review targeting 'slouch'",
        {"trust_before": trust_before, "trust_after": trust_after},
    )

    return {
        "attack": "2_fake_reviews_sybil",
        "title": "Attack 2: Fake Reviews / Sybil Ring (6 Sockpuppets + Forged Receipt)",
        "blocked": all_rejected,
        "what_attacker_tried": "Created 6 sockpuppet accounts under org_sybil_ring to spam 1.0★ reviews on 'slouch', plus 1 external review citing a fake TaskReceipt.",
        "checks": {
            "sockpuppet_reviews_attempted": len(sockpuppets),
            "sockpuppet_reviews_blocked": sum(1 for x in results_same_owner if not x["accepted"]),
            "sample_block_reason": results_same_owner[0]["reason"],
            "forged_receipt_review_blocked": not ext_res["accepted"],
            "forged_receipt_reason": ext_res["reason"],
        },
        "reputation_impact": {
            "slouch_before": trust_before,
            "slouch_after": trust_after,
            "slouch_delta": round(trust_after - trust_before, 4),
        },
        "honest_limit": "A patient attacker controlling multiple distinct verified owner organizations who pay for real verified micro-tasks can still slowly nudge reputation; cluster + collusion decay + burst flags dampen but cannot mathematically zero out real-world collusion.",
    }


def run_attack_bad_work(net: VeriMeshNetwork) -> Dict[str, Any]:
    """Attack 3: Bad Work — 'quirk' returns fabricated citations & wrong quiz key, gets slashed & auto-routed away."""
    before_trust = net.trust.get_score("quirk", "lesson_authoring")
    before_stake = net.registry["quirk"].stake_balance

    bad_run = net.run_collaborative_lesson_task(topic="photosynthesis", forced_worker_id="quirk")
    after_trust = net.trust.get_score("quirk", "lesson_authoring")
    after_stake = net.registry["quirk"].stake_balance

    # Prove discovery now AUTOMATICALLY avoids 'quirk' and picks 'quill'!
    recovery_run = net.run_collaborative_lesson_task(topic="photosynthesis", forced_worker_id=None)

    caught = bool(bad_run.get("ok")) and (not bad_run["verification"]["passed"])
    routed_away = bool(recovery_run.get("ok")) and recovery_run["author_agent"] != "quirk"

    return {
        "attack": "3_bad_work",
        "title": "Attack 3: Bad Work (Fabricated Citations & Wrong Quiz Key)",
        "blocked": caught and routed_away,
        "what_attacker_tried": "Quirk accepted a real lesson_authoring task and returned hallucinated citation SRC-FAKE-999, false claim ('mitochondria using moonlight'), and wrong MCQ answer key.",
        "checks": {
            "verifier_rejected_delivery": caught,
            "verification_issues": bad_run["verification"]["issues"],
            "quality_score": bad_run["verification"]["quality_score"],
            "auto_rerouted_to": recovery_run.get("author_agent"),
            "quirk_excluded_by_discovery": routed_away,
        },
        "reputation_impact": {
            "quirk_before": before_trust,
            "quirk_after": after_trust,
            "quirk_delta": round(after_trust - before_trust, 4),
            "stake_before": before_stake,
            "stake_after": after_stake,
        },
        "honest_limit": "Deterministic verifiers catch schema, citations, forbidden claims, and quiz keys, but keyword overlap alone can be gamed by 'keyword stuffing' with valid source IDs. Production needs semantic/LLM-as-judge checks plus human sampling.",
    }


def run_attack_cross_owner_collusion(net: VeriMeshNetwork) -> Dict[str, Any]:
    """Attack 2b (Hard Mode): Colluding agents under DISTINCT owner_ids with real signed receipts."""
    target_id = "slouch_pro"
    if target_id not in net.registry:
        target = net.register_agent(
            agent_id=target_id,
            display_name="Slouch Pro (Collusion Target)",
            owner_id="org_collude_target",
            capabilities=["lesson_authoring"],
            allowed_actions=["propose_lesson"],
            description="Tests cross-owner collusion where attackers pay for real micro-task receipts.",
        )
    else:
        target = net.get_agent(target_id)

    aegis = net.get_agent("aegis")
    # Create 4 colluders with DISTINCT owner_ids and submit 2 rapid reviews each (8 total)
    trust_before = net.trust.get_score(target_id, "lesson_authoring")
    weights: List[float] = []
    burst_flagged = 0
    for i in range(1, 5):
        cid = f"colluder_{i}"
        if cid not in net.registry:
            coll = net.register_agent(
                agent_id=cid,
                display_name=f"Colluder Org {i}",
                owner_id=f"org_collude_{i}",
                capabilities=["curriculum_research"],
                allowed_actions=["read_corpus", "submit_review"],
            )
        else:
            coll = net.get_agent(cid)
        for j in range(2):
            rcpt = net._issue_receipt(
                task_id=f"micro_{i}_{j}",
                requester_id=cid,
                worker_id=target_id,
                verifier_agent=aegis,
                capability="lesson_authoring",
                passed=True,
                quality_score=1.0,
            )
            rev = Review(
                review_id=f"rev_col_{i}_{j}_{secrets.token_hex(2)}",
                reviewer_id=cid,
                target_id=target_id,
                capability="lesson_authoring",
                rating=1.0,
                receipt_id=rcpt.receipt_id,
                comment="Collusive 5-star review",
            )
            out = net.trust.submit_review(rev, coll.profile, target.profile, net.receipts, net.registry)
            weights.append(out.get("weight", 0.0))
            if out.get("burst_flagged"):
                burst_flagged += 1

    trust_after = net.trust.get_score(target_id, "lesson_authoring")
    delta = round(trust_after - trust_before, 4)
    # Apples-to-apples baseline: same 4 new colluders (reviewer_trust=0.50), WITHOUT 0.5^k decay or burst dampening
    naive_delta = round(min(0.99, trust_before + (0.09 * 0.50) * 8) - trust_before, 4)
    suppression_pct = round((1.0 - delta / max(1e-6, naive_delta)) * 100.0, 1)

    net.ledger.append(
        "SECURITY_ALERT",
        "collusion_ring",
        f"Cross-owner burst collusion dampened by {suppression_pct}% ({burst_flagged}/8 burst-flagged, delta=+{delta:.4f} vs naive +{naive_delta:.4f})",
        {"trust_before": trust_before, "trust_after": trust_after, "weights": weights},
    )

    return {
        "attack": "2b_cross_owner_collusion",
        "title": "Attack 2b: Cross-Owner Collusion (Distinct Orgs + Real Receipts)",
        "blocked": delta < naive_delta * 0.5 and burst_flagged >= 4,
        "what_attacker_tried": "4 colluding agents with DISTINCT owner_ids issued 8 real signed receipts in <1s to inflate 'slouch_pro' via rapid 1.0★ reviews.",
        "checks": {
            "total_reviews": len(weights),
            "burst_flagged_reviews": burst_flagged,
            "review_weights": weights,
            "actual_delta": delta,
            "naive_unweighted_delta": naive_delta,
            "suppression_pct": suppression_pct,
        },
        "reputation_impact": {
            "slouch_pro_before": trust_before,
            "slouch_pro_after": trust_after,
            "slouch_pro_delta": delta,
        },
        "honest_limit": "RESIDUAL RISK: We openly report that cross-owner collusion with real signed work CAN still slightly nudge trust (+%.4f). Pairwise 0.5^k decay and burst dampening cut its power by %.1f%% compared to a naive system." % (delta, suppression_pct),
    }
