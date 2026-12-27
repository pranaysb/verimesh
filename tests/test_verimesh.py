"""Comprehensive test suite for VeriMesh (crypto, Sybil defense, 3 attacks, kill switch, ledger)."""

from __future__ import annotations

import time

from verimesh.attacks import (
    run_attack_bad_work,
    run_attack_cross_owner_collusion,
    run_attack_impersonation,
    run_attack_sybil_fake_reviews,
)
from verimesh.crypto import create_signed_envelope
from verimesh.models import AgentStatus, Review
from verimesh.network import build_default_network


def test_all_three_science_topics_succeed() -> None:
    net = build_default_network()
    for topic in ("photosynthesis", "states_of_matter", "simple_circuits"):
        res = net.run_collaborative_lesson_task(topic=topic)
        assert res["ok"] is True
        assert res["verification"]["passed"] is True
        assert res["verification"]["quality_score"] == 1.0
        assert len(res["lesson"]["citations"]) == 5
        assert len(res["lesson"]["quiz"]) == 3


def test_attack_2b_cross_owner_collusion_dampened() -> None:
    net = build_default_network()
    res = run_attack_cross_owner_collusion(net)
    assert res["blocked"] is True
    assert res["checks"]["burst_flagged_reviews"] >= 4
    assert res["checks"]["suppression_pct"] >= 65.0


def test_expired_clock_skew_envelope_rejected() -> None:
    net = build_default_network()
    atlas = net.get_agent("atlas")
    old_env = create_signed_envelope(
        atlas.keypair, "atlas", "RESEARCH_BRIEF", {"topic": "photosynthesis"}, timestamp=time.time() - 9999
    )
    ok, reason = net.verify_envelope("atlas", old_env)
    assert ok is False
    assert "stale_or_invalid_timestamp" in reason


def test_verifier_independence_enforced() -> None:
    net = build_default_network()
    # Revoke Aegis (the only independent verifier) — network must refuse to self-verify!
    net.set_agent_status("aegis", AgentStatus.REVOKED)
    res = net.run_collaborative_lesson_task(topic="photosynthesis")
    assert res["ok"] is False
    assert res["reason"] == "no_independent_verifier_found"


def test_three_agent_collaboration_succeeds() -> None:
    net = build_default_network()
    res = net.run_collaborative_lesson_task(topic="photosynthesis")
    assert res["ok"] is True
    assert res["research_agent"] == "atlas"
    assert res["author_agent"] == "quill"
    assert res["verifier_agent"] == "aegis"
    assert res["verification"]["passed"] is True
    assert res["verification"]["quality_score"] == 1.0
    assert res["reputation_update"]["after"] > res["reputation_update"]["before"]
    assert res["review_outcome"]["accepted"] is True


def test_attack_1_impersonation_blocked() -> None:
    net = build_default_network()
    res = run_attack_impersonation(net)
    assert res["blocked"] is True
    assert res["checks"]["forged_signature_rejected"] is True
    assert res["checks"]["tampered_payload_rejected"] is True
    assert res["checks"]["original_valid_accepted"] is True
    assert res["checks"]["replay_attack_rejected"] is True
    assert res["reputation_impact"]["phantom_delta"] < 0
    assert res["reputation_impact"]["atlas_unchanged"] is True


def test_attack_2_sybil_fake_reviews_blocked() -> None:
    net = build_default_network()
    res = run_attack_sybil_fake_reviews(net)
    assert res["blocked"] is True
    assert res["checks"]["sockpuppet_reviews_blocked"] == 6
    assert res["checks"]["forged_receipt_review_blocked"] is True
    assert res["reputation_impact"]["slouch_delta"] == 0.0


def test_attack_3_bad_work_slashed_and_avoided() -> None:
    net = build_default_network()
    res = run_attack_bad_work(net)
    assert res["blocked"] is True
    assert res["checks"]["verifier_rejected_delivery"] is True
    assert res["checks"]["quirk_excluded_by_discovery"] is True
    assert res["reputation_impact"]["quirk_delta"] < -0.15
    assert res["reputation_impact"]["stake_after"] < res["reputation_impact"]["stake_before"]


def test_capability_scoping_and_time_decay() -> None:
    net = build_default_network()
    now = time.time()
    high = net.trust.get_score("quill", "lesson_authoring", now=now)
    # Trust in another capability MUST remain neutral prior (0.50)!
    unrelated = net.trust.get_score("quill", "fact_verification", now=now)
    assert high > 0.70
    assert unrelated == 0.50
    # After 60 days (2 half-lives), trust decays cleanly toward 0.50
    decayed = net.trust.get_score("quill", "lesson_authoring", now=now + 60 * 86400)
    assert 0.50 < decayed < high


def test_human_kill_switch_and_revoke() -> None:
    net = build_default_network()
    net.set_agent_status("quill", AgentStatus.REVOKED, reason="test_revoke")
    res = net.run_collaborative_lesson_task(topic="photosynthesis")
    # Discovery must never pick revoked 'quill'
    assert res["author_agent"] != "quill"

    net.trigger_emergency_kill_switch(True)
    stopped = net.run_collaborative_lesson_task(topic="photosynthesis")
    assert stopped["ok"] is False
    assert stopped["reason"] == "emergency_kill_switch_active"


def test_audit_ledger_detects_tampering() -> None:
    net = build_default_network()
    net.run_collaborative_lesson_task(topic="photosynthesis")
    ok, _ = net.ledger.verify_integrity()
    assert ok is True
    # Tamper with an entry in place
    net.ledger._entries[1].summary = "TAMPERED LOG ENTRY"
    ok_after, reason = net.ledger.verify_integrity()
    assert ok_after is False
    assert "hash_mismatch" in reason


def test_duplicate_review_same_receipt_blocked() -> None:
    net = build_default_network()
    run = net.run_collaborative_lesson_task(topic="photosynthesis")
    rcpt_id = run["receipt"]["receipt_id"]
    dup = Review(
        review_id="rev_dup",
        reviewer_id="atlas",
        target_id="quill",
        capability="lesson_authoring",
        rating=1.0,
        receipt_id=rcpt_id,
    )
    res = net.trust.submit_review(dup, net.registry["atlas"], net.registry["quill"], net.receipts, net.registry)
    assert res["accepted"] is False
    assert res["reason"] == "receipt_already_reviewed"
