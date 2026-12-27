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
    assert res["checks"]["suppression_pct"] >= 55.0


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


def test_tampered_receipt_signature_rejected() -> None:
    net = build_default_network()
    aegis = net.get_agent("aegis")
    rcpt = net._issue_receipt("t_tamper", "atlas", "quill", aegis, "lesson_authoring", passed=True, quality_score=1.0)
    # Tamper with quality_score after verifier signed the receipt
    rcpt.quality_score = 0.0
    rev = Review(
        review_id="rev_tamper",
        reviewer_id="atlas",
        target_id="quill",
        capability="lesson_authoring",
        rating=1.0,
        receipt_id=rcpt.receipt_id,
    )
    res = net.trust.submit_review(rev, net.registry["atlas"], net.registry["quill"], net.receipts, net.registry)
    assert res["accepted"] is False
    assert res["reason"] == "invalid_receipt_signature"


def test_cross_capability_receipt_laundering_blocked() -> None:
    net = build_default_network()
    aegis = net.get_agent("aegis")
    rcpt = net._issue_receipt("t_launder", "atlas", "quill", aegis, "lesson_authoring", passed=True, quality_score=1.0)
    rev = Review(
        review_id="rev_launder",
        reviewer_id="atlas",
        target_id="quill",
        capability="fact_verification",  # Wrong capability!
        rating=1.0,
        receipt_id=rcpt.receipt_id,
    )
    res = net.trust.submit_review(rev, net.registry["atlas"], net.registry["quill"], net.receipts, net.registry)
    assert res["accepted"] is False
    assert res["reason"] == "receipt_capability_mismatch"


def test_positive_review_on_failed_receipt_blocked() -> None:
    net = build_default_network()
    aegis = net.get_agent("aegis")
    rcpt = net._issue_receipt("t_fail", "atlas", "quirk", aegis, "lesson_authoring", passed=False, quality_score=0.2)
    rev = Review(
        review_id="rev_praise_fail",
        reviewer_id="atlas",
        target_id="quirk",
        capability="lesson_authoring",
        rating=1.0,
        receipt_id=rcpt.receipt_id,
    )
    res = net.trust.submit_review(rev, net.registry["atlas"], net.registry["quirk"], net.receipts, net.registry)
    assert res["accepted"] is False
    assert res["reason"] == "cannot_praise_failed_task"


def test_sender_id_mismatch_and_nonce_pruning() -> None:
    net = build_default_network()
    atlas = net.get_agent("atlas")
    env = create_signed_envelope(atlas.keypair, "evil_spoof", "RESEARCH_BRIEF", {"topic": "photosynthesis"})
    ok, reason = net.verify_envelope("atlas", env)
    assert ok is False
    assert "sender_id_mismatch" in reason

    # Nonce pruning: verify valid envelope at t=1000, verify it's pruned at t=1400
    good = create_signed_envelope(atlas.keypair, "atlas", "RESEARCH_BRIEF", {"topic": "photosynthesis"}, timestamp=1000.0)
    ok2, _ = net.verifier.verify(good, atlas.profile.public_key_hex, atlas.profile.did, expected_sender_id="atlas", now=1000.0)
    assert ok2 is True
    assert len(net.verifier._seen_nonces) == 1
    net.verifier._prune_expired(now=1301.0)
    assert len(net.verifier._seen_nonces) == 0


def test_revoked_forced_worker_cannot_run() -> None:
    net = build_default_network()
    net.set_agent_status("quirk", AgentStatus.REVOKED, reason="audit_test")
    res = net.run_collaborative_lesson_task(topic="photosynthesis", forced_worker_id="quirk")
    assert res["ok"] is False
    assert res["reason"] == "forced_worker_not_active(REVOKED)"


def test_register_agent_blocks_identity_overwrite() -> None:
    net = build_default_network()
    try:
        net.register_agent("atlas", "Evil Atlas", "org_evil", ["curriculum_research"], ["read_corpus"])
        assert False, "Expected ValueError on duplicate agent_id"
    except ValueError as exc:
        assert "already registered" in str(exc)


def test_keyword_stuffing_bypass_blocked() -> None:
    net = build_default_network()
    aegis = net.get_agent("aegis")
    stuffed = {
        "title": "Stuffed",
        "topic": "photosynthesis",
        "grade_level": 8,
        "summary": "Water freezes into fire. glucose chloroplasts thylakoid stroma stomata.",
        "citations": ["SRC-BIO-01", "SRC-BIO-02", "SRC-BIO-03", "SRC-BIO-04", "SRC-BIO-05"],
        "quiz": [
            {"question": "Q1", "options": ["Chloroplasts", "Wrong"], "answer_index": 0, "source_id": "SRC-BIO-02"},
            {"question": "Q2", "options": ["Thylakoid", "Wrong"], "answer_index": 0, "source_id": "SRC-BIO-03"},
            {"question": "Q3", "options": ["Stomata", "Wrong"], "answer_index": 0, "source_id": "SRC-BIO-05"},
        ],
    }
    vr = aegis.verify_lesson("t_stuff", "evil", stuffed, expected_topic="photosynthesis")
    assert vr.passed is False
    assert "summary_not_grounded_in_cited_sources" in vr.issues


def test_off_topic_lesson_rejected_by_verifier() -> None:
    net = build_default_network()
    atlas = net.get_agent("atlas")
    quill = net.get_agent("quill")
    aegis = net.get_agent("aegis")
    # Build a valid photosynthesis lesson, then submit it for simple_circuits!
    bio_lesson = quill.author_lesson(atlas.run_research("photosynthesis"))
    vr = aegis.verify_lesson("t_offtopic", "quill", bio_lesson, expected_topic="simple_circuits")
    assert vr.passed is False
    assert any("topic_mismatch" in i for i in vr.issues)
    assert any("off_topic_citations" in i for i in vr.issues)


def test_quirk_uses_requested_topic_title() -> None:
    net = build_default_network()
    res = net.run_collaborative_lesson_task(topic="simple_circuits", forced_worker_id="quirk")
    assert res["ok"] is True
    assert res["verification"]["passed"] is False
    assert "Simple Electric Circuits" in res["lesson"]["title"]


def test_nan_rating_and_quality_score_rejected() -> None:
    net = build_default_network()
    aegis = net.get_agent("aegis")
    rcpt = net._issue_receipt("t_nan", "atlas", "quill", aegis, "lesson_authoring", passed=True, quality_score=1.0)
    r_nan = Review("rev_nan", "atlas", "quill", "lesson_authoring", float("nan"), receipt_id=rcpt.receipt_id)
    out = net.trust.submit_review(r_nan, net.registry["atlas"], net.registry["quill"], net.receipts, net.registry)
    assert out["accepted"] is False
    assert out["reason"] == "invalid_review_rating"

    try:
        net.trust.record_task_outcome(net.registry["quill"], "lesson_authoring", True, float("nan"), 10.0)
        assert False, "Expected ValueError on NaN quality_score"
    except ValueError:
        pass


def test_duplicate_citations_and_quiz_questions_rejected() -> None:
    net = build_default_network()
    atlas = net.get_agent("atlas")
    quill = net.get_agent("quill")
    aegis = net.get_agent("aegis")

    dup_cites = quill.author_lesson(atlas.run_research("photosynthesis"))
    dup_cites["citations"] = ["SRC-BIO-01", "SRC-BIO-01", "SRC-BIO-01"]
    assert aegis.verify_lesson("t_dc", "evil", dup_cites, expected_topic="photosynthesis").passed is False

    dup_quiz = quill.author_lesson(atlas.run_research("photosynthesis"))
    dup_quiz["quiz"] = [dup_quiz["quiz"][0], dup_quiz["quiz"][0], dup_quiz["quiz"][0]]
    assert aegis.verify_lesson("t_dq", "evil", dup_quiz, expected_topic="photosynthesis").passed is False


def test_register_agent_during_kill_switch_starts_paused() -> None:
    net = build_default_network()
    net.trigger_emergency_kill_switch(True)
    rogue = net.register_agent("rogue_new", "Rogue", "org_x", ["lesson_authoring"], ["propose_lesson"])
    assert rogue.profile.status == AgentStatus.PAUSED
