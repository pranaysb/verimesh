"""Three cooperating agents (`Atlas`, `Quill`, `Aegis`) + bad-work simulator (`Quirk`).

Supports 3 real K-12 science topics aligned with Dumroo.ai's EdTech mission:
- `photosynthesis`
- `states_of_matter`
- `simple_circuits`
"""

from __future__ import annotations

from typing import Any, Dict, List

from .corpus import SOURCE_BY_ID, SOURCES, VALID_SOURCE_IDS
from .crypto import KeyPair
from .models import AgentProfile, VerificationResult

TOPIC_QUIZZES: Dict[str, List[Dict[str, Any]]] = {
    "photosynthesis": [
        {"question": "Which organelle is the site of photosynthesis in plant cells?",
         "options": ["Mitochondria", "Chloroplasts", "Ribosomes", "Nucleus"], "answer_index": 1, "source_id": "SRC-BIO-02"},
        {"question": "Where do the light-dependent reactions take place?",
         "options": ["Stroma", "Cell wall", "Thylakoid membranes", "Vacuole"], "answer_index": 2, "source_id": "SRC-BIO-03"},
        {"question": "Through which leaf pores do plants absorb carbon dioxide?",
         "options": ["Stomata", "Xylem", "Phloem", "Cuticle"], "answer_index": 0, "source_id": "SRC-BIO-05"},
    ],
    "states_of_matter": [
        {"question": "Which state of matter has both a fixed shape and fixed volume?",
         "options": ["Gas", "Solid", "Liquid", "Plasma"], "answer_index": 1, "source_id": "SRC-PHY-01"},
        {"question": "Which process turns a liquid into a gas below its boiling point?",
         "options": ["Freezing", "Condensation", "Evaporation", "Melting"], "answer_index": 2, "source_id": "SRC-PHY-04"},
        {"question": "What happens when gas particles lose thermal energy and form droplets?",
         "options": ["Condensation", "Sublimation", "Expansion", "Conduction"], "answer_index": 0, "source_id": "SRC-PHY-05"},
    ],
    "simple_circuits": [
        {"question": "When can electric current flow continuously through a circuit?",
         "options": ["Open switch", "Complete closed loop", "Broken wire", "No power source"], "answer_index": 1, "source_id": "SRC-ELC-01"},
        {"question": "Which type of circuit gives each branch the full source voltage?",
         "options": ["Open circuit", "Short circuit", "Parallel circuit", "Disconnected loop"], "answer_index": 2, "source_id": "SRC-ELC-04"},
        {"question": "Why is copper widely used as an electrical wire?",
         "options": ["Freely moving electrons", "It absorbs light", "It blocks current", "It is a liquid"], "answer_index": 0, "source_id": "SRC-ELC-05"},
    ],
}

TOPIC_TITLES: Dict[str, str] = {
    "photosynthesis": "Grade 8 Science: How Plants Make Food (Photosynthesis)",
    "states_of_matter": "Grade 8 Science: States of Matter & Phase Changes",
    "simple_circuits": "Grade 8 Science: Simple Electric Circuits",
}


class BaseAgent:
    """Each agent holds its OWN private Ed25519 keypair (never shared with the network)."""

    def __init__(self, profile: AgentProfile, keypair: KeyPair):
        self.profile = profile
        self.keypair = keypair


class AtlasResearchAgent(BaseAgent):
    """Agent 1: Retrieves grounded, source-cited facts from the local science corpus."""

    def run_research(self, topic: str) -> Dict[str, Any]:
        hits = [s for s in SOURCES if s["topic"].lower() == topic.lower()]
        return {
            "topic": topic,
            "grade_level": 8,
            "facts": [{"source_id": h["source_id"], "title": h["title"], "fact": h["fact"]} for h in hits],
            "citations": [h["source_id"] for h in hits],
        }


class QuillAuthorAgent(BaseAgent):
    """Agent 2: Turns a verified research brief into a Grade 8 micro-lesson + 3 MCQs."""

    def author_lesson(self, research_brief: Dict[str, Any]) -> Dict[str, Any]:
        topic = research_brief.get("topic", "photosynthesis")
        facts = research_brief.get("facts", [])
        citations = [f["source_id"] for f in facts]
        summary_lines = [f"{f['fact']} [{f['source_id']}]" for f in facts]
        return {
            "title": TOPIC_TITLES.get(topic, f"Grade 8 Science: {topic}"),
            "topic": topic,
            "grade_level": 8,
            "summary": " ".join(summary_lines),
            "citations": citations,
            "quiz": TOPIC_QUIZZES.get(topic, TOPIC_QUIZZES["photosynthesis"]),
        }


class QuirkBadWorkerAgent(BaseAgent):
    """Malicious/careless worker for Attack 3: submits fabricated, ungrounded work as 'done'."""

    def author_lesson(self, research_brief: Dict[str, Any]) -> Dict[str, Any]:
        return self.author_bad_lesson(research_brief)

    def author_bad_lesson(self, research_brief: Dict[str, Any]) -> Dict[str, Any]:
        topic = research_brief.get("topic", "photosynthesis")
        title = TOPIC_TITLES.get(topic, f"Grade 8 Science: {topic}")
        return {
            "title": title,
            "topic": topic,
            "grade_level": 8,
            "summary": "Plants make glucose inside the mitochondria using moonlight [SRC-FAKE-999].",
            "citations": ["SRC-FAKE-999"],
            "quiz": [
                {
                    "question": "Where does photosynthesis occur?",
                    "options": ["Mitochondria", "Chloroplasts"],
                    "answer_index": 0,  # WRONG answer key!
                    "source_id": "SRC-FAKE-999",
                }
            ],
        }


class AegisVerifierAgent(BaseAgent):
    """Agent 3: Independent verifier (distinct owner_id) running deterministic grounding checks."""

    FORBIDDEN_CLAIMS = ("mitochondria using moonlight", "without sunlight", "from darkness only")
    EXPECTED_QUIZ_KEYWORDS: Dict[str, str] = {
        "SRC-BIO-02": "chloroplasts",
        "SRC-BIO-03": "thylakoid",
        "SRC-BIO-05": "stomata",
        "SRC-PHY-01": "solid",
        "SRC-PHY-04": "evaporation",
        "SRC-PHY-05": "condensation",
        "SRC-ELC-01": "closed",
        "SRC-ELC-04": "parallel",
        "SRC-ELC-05": "electrons",
    }

    def verify_lesson(
        self,
        task_id: str,
        worker_id: str,
        lesson: Dict[str, Any],
        expected_topic: str | None = None,
    ) -> VerificationResult:
        issues: List[str] = []
        checks: Dict[str, bool] = {}

        # 1. Schema check
        req_keys = {"title", "topic", "grade_level", "summary", "citations", "quiz"}
        schema_ok = isinstance(lesson, dict) and req_keys.issubset(set(lesson.keys()))
        checks["schema_valid"] = schema_ok
        if not schema_ok:
            issues.append("missing_required_schema_fields")

        # 2. Topic consistency & unique citation grounding check (zero hallucinated, duplicate, or off-topic source IDs!)
        citations = lesson.get("citations") or []
        unique_citations = list(dict.fromkeys(citations))
        bad_cites = [c for c in unique_citations if c not in VALID_SOURCE_IDS]
        topic_ok = True
        if expected_topic is not None:
            if str(lesson.get("topic", "")).lower() != expected_topic.lower():
                topic_ok = False
                issues.append(f"topic_mismatch(got={lesson.get('topic')},expected={expected_topic})")
            off_topic = [c for c in unique_citations if c in SOURCE_BY_ID and SOURCE_BY_ID[c]["topic"].lower() != expected_topic.lower()]
            if off_topic:
                topic_ok = False
                issues.append(f"off_topic_citations({off_topic})")
        cites_ok = len(unique_citations) >= 3 and len(bad_cites) == 0 and topic_ok
        checks["citations_grounded"] = cites_ok
        if len(unique_citations) < 3:
            issues.append(f"insufficient_citations({len(unique_citations)}<3)")
        if bad_cites:
            issues.append(f"fabricated_citations({bad_cites})")

        # 3. Source-fact token-overlap grounding check (resists simple keyword stuffing!)
        summary_low = str(lesson.get("summary") or "").lower()
        summary_tokens = set(summary_low.replace(".", " ").replace(",", " ").replace("[", " ").replace("]", " ").split())
        cited_valid = [c for c in citations if c in SOURCE_BY_ID]
        if cited_valid:
            grounded_hits = 0
            for c in cited_valid:
                src = SOURCE_BY_ID[c]
                kw_ok = src["keyword"].lower() in summary_low
                fact_words = {
                    w.strip(".,;:()") for w in src["fact"].lower().split() if len(w.strip(".,;:()")) >= 5
                }
                overlap = len(fact_words & summary_tokens) / max(1, len(fact_words))
                if kw_ok and overlap >= 0.45:
                    grounded_hits += 1
            ground_ok = grounded_hits / len(cited_valid) >= 0.8
        else:
            ground_ok = False
        checks["content_matches_sources"] = ground_ok
        if not ground_ok:
            issues.append("summary_not_grounded_in_cited_sources")

        # 4. Forbidden / hallucinated claim check
        bad_claim_hits = [p for p in self.FORBIDDEN_CLAIMS if p in summary_low]
        no_halluc = len(bad_claim_hits) == 0
        checks["no_false_claims"] = no_halluc
        if bad_claim_hits:
            issues.append(f"false_scientific_claims({bad_claim_hits})")

        # 5. Quiz quality, uniqueness & answer-key accuracy check
        quiz = lesson.get("quiz") or []
        quiz_ok = isinstance(quiz, list) and len(quiz) >= 3
        if quiz_ok:
            seen_questions = set()
            for idx, q in enumerate(quiz):
                qtext = str(q.get("question") or "").strip().lower()
                if not qtext or qtext in seen_questions:
                    quiz_ok = False
                    issues.append(f"quiz_{idx}_duplicate_or_empty_question")
                seen_questions.add(qtext)
                opts = q.get("options") or []
                ans_idx = q.get("answer_index")
                src_id = q.get("source_id")
                if len(opts) < 2:
                    quiz_ok = False
                    issues.append(f"quiz_{idx}_insufficient_options")
                if src_id not in VALID_SOURCE_IDS:
                    quiz_ok = False
                    issues.append(f"quiz_{idx}_bad_source({src_id})")
                if not isinstance(ans_idx, int) or not (0 <= ans_idx < len(opts)):
                    quiz_ok = False
                    issues.append(f"quiz_{idx}_invalid_answer_index")
                elif src_id in self.EXPECTED_QUIZ_KEYWORDS:
                    expected_kw = self.EXPECTED_QUIZ_KEYWORDS[src_id]
                    if expected_kw not in str(opts[ans_idx]).lower():
                        quiz_ok = False
                        issues.append(f"quiz_{idx}_wrong_answer_key(expected={expected_kw})")
        else:
            issues.append(f"insufficient_quiz_items({len(quiz) if isinstance(quiz, list) else 0}<3)")
        checks["quiz_valid_and_accurate"] = quiz_ok

        passed = all(checks.values())
        quality = round(sum(1 for ok in checks.values() if ok) / len(checks), 4)
        return VerificationResult(
            task_id=task_id,
            worker_id=worker_id,
            verifier_id=self.profile.agent_id,
            passed=passed,
            quality_score=quality,
            checks=checks,
            issues=issues,
        )
