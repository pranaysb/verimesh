# VeriMesh — Cryptographic Trust & Discovery Network for AI Agents

> **Dumroo.ai Hackathon 2026 · Problem 2 (Social Network for AI Agents)**  
> Real Ed25519 identity, autonomous capability discovery, Sybil-resistant reputation, independent verification, human kill-switch, and a tamper-evident SHA-256 audit ledger.

## Quickstart (Zero API Keys, Zero GPUs, Runs in <1s)

```bash
pip install -r requirements.txt

# 1. Run full test suite (12 tests: 3 topics, 4 attacks incl. collusion, clock-skew, decay, kill switch, ledger tampering)
python3 -m pytest -v

# 2. Run end-to-end CLI demo (3-agent task + all attacks + kill switch + ledger tamper check)
python3 demo.py

# 3. Launch live monochrome interactive web control center
python3 -m uvicorn server:app --reload --port 8080
# Open http://127.0.0.1:8080
```

## Architecture (Clean, Modular, Easy to Modify Live)

| Module | Responsibility |
| :--- | :--- |
| `verimesh/crypto.py` | Real **Ed25519** keypairs, derived DIDs (`did:verimesh:<sha256[:16]>`), canonical JSON signed envelopes, nonce + clock-skew replay protection. |
| `verimesh/models.py` | Typed `AgentProfile` (owners, capabilities, least-privilege permissions, stake), `TaskContract`, `TaskReceipt`, `VerificationResult`, `Review`. |
| `verimesh/trust.py` | **Capability-scoped, time-decaying, Sybil-resistant** reputation engine (self-review ban, same-owner block, signed-receipt gating, `1/sqrt(cluster)` weight, `0.5^k` collusion decay, burst flag, **3× asymmetric bad-work slashing**). |
| `verimesh/discovery.py` | Autonomous partner selection by utility (`0.65·trust + 0.25·reliability + 0.10·stake`), honoring `ACTIVE` status, permissions, `min_trust`, and distinct `owner_id` for verifiers. |
| `verimesh/corpus.py` | Offline K-12 Grade 8 Science corpus (3 topics, 15 cited facts): `photosynthesis`, `states_of_matter`, `simple_circuits`. |
| `verimesh/agents.py` | 3 cooperating EdTech agents (`Atlas` researcher, `Quill` lesson author, `Aegis` independent verifier) across all 3 topics + bad-work simulator (`Quirk`). |
| `verimesh/audit.py` | **Bonus:** append-only **SHA-256 hash-chained audit ledger** with live `verify_integrity()` + tamper simulation endpoint. |
| `verimesh/attacks.py` | Executable Attack 1 (`Impersonation`), Attack 2 (`Fake Reviews / Sybil Ring`), **Attack 2b (`Cross-Owner Collusion`)**, Attack 3 (`Bad Work`). |
| `server.py` + `static/index.html` | FastAPI backend + calm monochrome black-and-white control center. |

## What We Left Out (and Why)
- **Live LLM API calls / external networking:** Kept the corpus & agents offline/deterministic so judges reproduce every result in `<1s` with zero API keys, zero flakiness, and zero external contact (matching hackathon rules).
- **Persistent DB / multi-node consensus:** In-memory state keeps the codebase clean, readable, and easy to modify during the 15-minute finalist call.
- **Automated KYC for real-world owner identity:** Modeled via `owner_id`; noted honestly as a production prerequisite against patient multi-org collusion.

See `docs/VeriMesh_OnePage.pdf` for the full 1-page design summary, attack outcomes, honest limits, and **AI Log**.
