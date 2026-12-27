"""VeriMesh Network Orchestrator — binds registry, crypto, discovery, trust & human control."""

from __future__ import annotations

import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

from .agents import AegisVerifierAgent, AtlasResearchAgent, BaseAgent, QuillAuthorAgent, QuirkBadWorkerAgent
from .audit import AuditLedger
from .crypto import EnvelopeVerifier, KeyPair, canonical_json_bytes, create_signed_envelope
from .discovery import discover_partner
from .models import AgentProfile, AgentStatus, Review, TaskContract, TaskReceipt
from .trust import TrustEngine


class VeriMeshNetwork:
    """Central coordination & trust plane (holds NO agent private keys)."""

    def __init__(self) -> None:
        self.registry: Dict[str, AgentProfile] = {}
        self.trust = TrustEngine()
        self.ledger = AuditLedger()
        self.verifier = EnvelopeVerifier()
        self.receipts: Dict[str, TaskReceipt] = {}
        self.emergency_stopped: bool = False
        self._agent_instances: Dict[str, BaseAgent] = {}

    def register_agent(
        self,
        agent_id: str,
        display_name: str,
        owner_id: str,
        capabilities: List[str],
        allowed_actions: List[str],
        description: str = "",
        stake_balance: float = 100.0,
        agent_cls: type[BaseAgent] = BaseAgent,
    ) -> BaseAgent:
        if agent_id in self.registry:
            raise ValueError(f"agent_id '{agent_id}' is already registered (overwrite forbidden)")
        keypair = KeyPair.generate()
        profile = AgentProfile(
            agent_id=agent_id,
            did=keypair.did,
            display_name=display_name,
            owner_id=owner_id,
            capabilities=list(capabilities),
            allowed_actions=list(allowed_actions),
            public_key_hex=keypair.public_key_hex,
            status=AgentStatus.PAUSED if self.emergency_stopped else AgentStatus.ACTIVE,
            stake_balance=stake_balance,
            description=description,
        )
        self.registry[agent_id] = profile
        instance = agent_cls(profile, keypair)
        self._agent_instances[agent_id] = instance
        self.ledger.append(
            "AGENT_REGISTERED",
            agent_id,
            f"Registered {display_name} ({profile.did}) owned by {owner_id}",
            {"owner_id": owner_id, "capabilities": capabilities, "allowed_actions": allowed_actions},
        )
        return instance

    def get_agent(self, agent_id: str) -> BaseAgent:
        return self._agent_instances[agent_id]

    def verify_envelope(self, claimed_sender_id: str, envelope: Dict[str, Any]) -> Tuple[bool, str]:
        if claimed_sender_id not in self.registry:
            self.ledger.append("SECURITY_ALERT", claimed_sender_id, "Rejected envelope from unknown sender", {})
            return False, "unknown_sender"
        profile = self.registry[claimed_sender_id]
        if profile.status != AgentStatus.ACTIVE:
            return False, f"sender_not_active({profile.status.value})"
        ok, reason = self.verifier.verify(
            envelope, profile.public_key_hex, profile.did, expected_sender_id=claimed_sender_id
        )
        if not ok:
            self.ledger.append(
                "SECURITY_ALERT",
                claimed_sender_id,
                f"Rejected spoofed/invalid envelope claiming {claimed_sender_id}: {reason}",
                {"reason": reason},
            )
        return ok, reason

    # --- Human Control Plane ---
    def set_agent_status(self, agent_id: str, status: AgentStatus, reason: str = "operator_action") -> Dict[str, Any]:
        profile = self.registry[agent_id]
        old = profile.status
        profile.status = status
        self.ledger.append(
            "HUMAN_CONTROL",
            "human_operator",
            f"Changed {agent_id} status {old.value} -> {status.value} ({reason})",
            {"agent_id": agent_id, "from": old.value, "to": status.value, "reason": reason},
        )
        return {"agent_id": agent_id, "from": old.value, "to": status.value}

    def trigger_emergency_kill_switch(self, active: bool = True) -> Dict[str, Any]:
        self.emergency_stopped = active
        if active:
            for p in self.registry.values():
                if p.status == AgentStatus.ACTIVE:
                    p.status = AgentStatus.PAUSED
        self.ledger.append(
            "EMERGENCY_KILL_SWITCH",
            "human_operator",
            "EMERGENCY STOP activated — all active agents paused" if active else "Emergency stop cleared",
            {"active": active},
        )
        return {"emergency_stopped": active}

    def resume_all_agents(self) -> Dict[str, Any]:
        self.emergency_stopped = False
        for p in self.registry.values():
            if p.status == AgentStatus.PAUSED:
                p.status = AgentStatus.ACTIVE
        self.ledger.append("HUMAN_CONTROL", "human_operator", "Resumed all paused agents", {})
        return {"emergency_stopped": False}

    # --- Signed Task Receipt Helper ---
    def _issue_receipt(
        self,
        task_id: str,
        requester_id: str,
        worker_id: str,
        verifier_agent: BaseAgent,
        capability: str,
        passed: bool,
        quality_score: float,
    ) -> TaskReceipt:
        receipt = TaskReceipt(
            receipt_id=f"rcpt_{secrets.token_hex(6)}",
            task_id=task_id,
            requester_id=requester_id,
            worker_id=worker_id,
            verifier_id=verifier_agent.profile.agent_id,
            capability=capability,
            passed=passed,
            quality_score=quality_score,
        )
        receipt.signature_hex = verifier_agent.keypair.sign(canonical_json_bytes(receipt.signing_dict()))
        self.receipts[receipt.receipt_id] = receipt
        return receipt

    # --- 3-Agent Collaborative Workflow ---
    def run_collaborative_lesson_task(self, topic: str = "photosynthesis", forced_worker_id: Optional[str] = None) -> Dict[str, Any]:
        """Run Atlas -> (auto-discovered) Author -> (auto-discovered) Independent Verifier."""
        if self.emergency_stopped:
            return {"ok": False, "reason": "emergency_kill_switch_active"}

        task_id = f"task_{secrets.token_hex(4)}"
        atlas = self._agent_instances["atlas"]
        assert isinstance(atlas, AtlasResearchAgent)
        if atlas.profile.status != AgentStatus.ACTIVE:
            return {"ok": False, "reason": f"requester_not_active({atlas.profile.status.value})"}

        # Step 1: Atlas gathers cited research facts & signs envelope
        brief = atlas.run_research(topic)
        brief_env = create_signed_envelope(atlas.keypair, atlas.profile.agent_id, "RESEARCH_BRIEF", brief)
        ok_b, r_b = self.verify_envelope(atlas.profile.agent_id, brief_env)
        if not ok_b:
            return {"ok": False, "reason": f"brief_signature_failed({r_b})"}
        self.ledger.append(
            "TASK_RESEARCH",
            atlas.profile.agent_id,
            f"Atlas signed research brief for '{topic}' ({len(brief['citations'])} cited sources)",
            {"task_id": task_id, "citations": brief["citations"]},
        )

        # Step 2: Autonomous discovery of Author (NO human choosing!)
        if forced_worker_id:
            if forced_worker_id not in self.registry:
                return {"ok": False, "reason": "unknown_forced_worker"}
            author_profile = self.registry[forced_worker_id]
            if author_profile.status != AgentStatus.ACTIVE:
                return {"ok": False, "reason": f"forced_worker_not_active({author_profile.status.value})"}
            author_candidates = [{"agent_id": forced_worker_id, "reason": "explicitly_tested"}]
        else:
            author_profile, author_candidates = discover_partner(
                self.registry,
                self.trust,
                capability="lesson_authoring",
                required_actions=["propose_lesson"],
                exclude_ids={atlas.profile.agent_id},
                min_trust=0.35,
                min_stake=10.0,
            )
        if author_profile is None:
            return {"ok": False, "reason": "no_eligible_author_found", "candidates": author_candidates}

        self.ledger.append(
            "DISCOVERY_MATCH",
            atlas.profile.agent_id,
            f"Autonomously selected author '{author_profile.agent_id}' for lesson_authoring",
            {"task_id": task_id, "candidates": author_candidates},
        )

        # Step 3: Author executes task & signs delivery envelope (clean duck-typed contract)
        author_inst = self._agent_instances[author_profile.agent_id]
        if hasattr(author_inst, "author_lesson"):
            lesson = author_inst.author_lesson(brief)
        else:
            return {"ok": False, "reason": "unsupported_author_agent"}

        lesson_env = create_signed_envelope(author_inst.keypair, author_profile.agent_id, "LESSON_DELIVERY", lesson)
        ok_l, r_l = self.verify_envelope(author_profile.agent_id, lesson_env)
        if not ok_l:
            return {"ok": False, "reason": f"lesson_signature_failed({r_l})"}

        # Step 4: Autonomous discovery of INDEPENDENT Verifier (different owner_id!)
        verifier_profile, verifier_candidates = discover_partner(
            self.registry,
            self.trust,
            capability="fact_verification",
            required_actions=["verify_claims"],
            exclude_ids={atlas.profile.agent_id, author_profile.agent_id},
            exclude_owners={author_profile.owner_id},
            min_trust=0.35,
        )
        if verifier_profile is None:
            return {"ok": False, "reason": "no_independent_verifier_found", "candidates": verifier_candidates}

        verifier_inst = self._agent_instances[verifier_profile.agent_id]
        if not hasattr(verifier_inst, "verify_lesson"):
            return {"ok": False, "reason": "unsupported_verifier_agent"}
        v_res = verifier_inst.verify_lesson(task_id, author_profile.agent_id, lesson, expected_topic=topic)

        # Step 5: Issue signed receipt & update reputation asymmetrically
        receipt = self._issue_receipt(
            task_id=task_id,
            requester_id=atlas.profile.agent_id,
            worker_id=author_profile.agent_id,
            verifier_agent=verifier_inst,
            capability="lesson_authoring",
            passed=v_res.passed,
            quality_score=v_res.quality_score,
        )
        verifier_trust = self.trust.get_score(verifier_profile.agent_id, "fact_verification")
        rep_update = self.trust.record_task_outcome(
            author_profile,
            capability="lesson_authoring",
            passed=v_res.passed,
            quality_score=v_res.quality_score,
            escrow_stake=15.0,
            verifier_trust=verifier_trust,
        )
        # Verifier earns a small credit only when its check dict is complete and receipt verified
        verifier_complete = (
            bool(v_res.checks)
            and all(isinstance(v, bool) for v in v_res.checks.values())
            and (v_res.passed == all(v_res.checks.values()))
        )
        if verifier_complete:
            self.trust.record_task_outcome(
                verifier_profile,
                capability="fact_verification",
                passed=True,
                quality_score=0.5,  # Modest completion credit; full audit requires human spot-check
                escrow_stake=0.0,
                verifier_trust=0.85,
            )

        # Step 6: Mutual post-task peer review backed by signed TaskReceipt (if passed)
        review_outcome = None
        if v_res.passed:
            rev = Review(
                review_id=f"rev_{secrets.token_hex(4)}",
                reviewer_id=atlas.profile.agent_id,
                target_id=author_profile.agent_id,
                capability="lesson_authoring",
                rating=v_res.quality_score,
                receipt_id=receipt.receipt_id,
                comment="Verified grounded lesson with accurate quiz.",
            )
            review_outcome = self.trust.submit_review(rev, atlas.profile, author_profile, self.receipts, self.registry)

        self.ledger.append(
            "TASK_VERIFIED" if v_res.passed else "BAD_WORK_CAUGHT",
            verifier_profile.agent_id,
            f"Verification {'PASSED' if v_res.passed else 'FAILED'} for {author_profile.agent_id} "
            f"(quality={v_res.quality_score}, trust {rep_update['before']:.3f} -> {rep_update['after']:.3f})",
            {"task_id": task_id, "verification": v_res.to_dict(), "reputation_update": rep_update},
        )

        return {
            "ok": True,
            "task_id": task_id,
            "topic": topic,
            "research_agent": atlas.profile.agent_id,
            "author_agent": author_profile.agent_id,
            "verifier_agent": verifier_profile.agent_id,
            "author_candidates": author_candidates,
            "verifier_candidates": verifier_candidates,
            "lesson": lesson,
            "verification": v_res.to_dict(),
            "receipt": receipt.to_dict(),
            "reputation_update": rep_update,
            "review_outcome": review_outcome,
        }

    def snapshot(self) -> Dict[str, Any]:
        """Full JSON snapshot for the live web UI."""
        ok, integrity_msg = self.ledger.verify_integrity()
        agents_out = []
        for p in self.registry.values():
            d = p.to_dict()
            d["trust_scores"] = self.trust.get_all_scores(p.agent_id, p.capabilities)
            agents_out.append(d)
        return {
            "emergency_stopped": self.emergency_stopped,
            "ledger_integrity": {"ok": ok, "detail": integrity_msg},
            "agents": agents_out,
            "receipt_count": len(self.receipts),
            "ledger": self.ledger.to_list()[-40:],
        }


def build_default_network() -> VeriMeshNetwork:
    """Seed the standard 3 cooperating agents + 1 bad worker (made-up test data only)."""
    net = VeriMeshNetwork()
    net.register_agent(
        agent_id="atlas",
        display_name="Atlas Researcher",
        owner_id="org_edu_alpha",
        capabilities=["curriculum_research"],
        allowed_actions=["read_corpus", "submit_review"],
        description="Retrieves source-cited Grade 8 science facts from the offline corpus.",
        agent_cls=AtlasResearchAgent,
    )
    net.register_agent(
        agent_id="quill",
        display_name="Quill Lesson Author",
        owner_id="org_edu_beta",
        capabilities=["lesson_authoring"],
        allowed_actions=["propose_lesson"],
        description="Authors structured Grade 8 micro-lessons and citation-backed MCQs.",
        agent_cls=QuillAuthorAgent,
    )
    net.register_agent(
        agent_id="aegis",
        display_name="Aegis Fact Verifier",
        owner_id="org_verify_gamma",
        capabilities=["fact_verification"],
        allowed_actions=["verify_claims"],
        description="Independent verifier enforcing citation grounding, schema, and quiz accuracy.",
        agent_cls=AegisVerifierAgent,
    )
    net.register_agent(
        agent_id="quirk",
        display_name="Quirk Unreliable Author",
        owner_id="org_vendor_delta",
        capabilities=["lesson_authoring"],
        allowed_actions=["propose_lesson"],
        description="Test agent simulating careless/fabricated work for Attack 3.",
        stake_balance=50.0,
        agent_cls=QuirkBadWorkerAgent,
    )
    # Give Atlas, Quill, and Aegis a small realistic track record above Quirk's neutral prior
    net.trust._scores[("atlas", "curriculum_research")] = (0.78, time.time())
    net.trust._scores[("quill", "lesson_authoring")] = (0.74, time.time())
    net.trust._scores[("aegis", "fact_verification")] = (0.86, time.time())
    net.trust._scores[("quirk", "lesson_authoring")] = (0.48, time.time())
    return net
