"""FastAPI server for VeriMesh live black-and-white control center."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Dict

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from verimesh.attacks import (
    run_attack_bad_work,
    run_attack_cross_owner_collusion,
    run_attack_impersonation,
    run_attack_sybil_fake_reviews,
)
from verimesh.corpus import TOPICS
from verimesh.models import AgentStatus
from verimesh.network import VeriMeshNetwork, build_default_network

ROOT = Path(__file__).resolve().parent
app = FastAPI(title="VeriMesh — Cryptographic Trust Network for AI Agents")
app.mount("/static", StaticFiles(directory=str(ROOT / "static")), name="static")

_STATE: Dict[str, VeriMeshNetwork] = {"net": build_default_network()}
_STATE_LOCK = threading.RLock()


def _net() -> VeriMeshNetwork:
    return _STATE["net"]


class StatusBody(BaseModel):
    status: str
    reason: str = "operator_action"


class TaskBody(BaseModel):
    topic: str = "photosynthesis"


@app.get("/")
def home() -> FileResponse:
    return FileResponse(str(ROOT / "static" / "index.html"))


@app.get("/api/topics")
def get_topics():
    return {"topics": TOPICS}


@app.get("/api/state")
def get_state():
    with _STATE_LOCK:
        return _net().snapshot()


@app.post("/api/reset")
def reset_network():
    with _STATE_LOCK:
        _STATE["net"] = build_default_network()
        return _net().snapshot()


@app.post("/api/task/run")
def run_task(body: TaskBody = TaskBody()):
    if body.topic not in TOPICS:
        raise HTTPException(status_code=400, detail=f"Unknown topic '{body.topic}'. Valid: {TOPICS}")
    with _STATE_LOCK:
        result = _net().run_collaborative_lesson_task(topic=body.topic)
        return {"result": result, "state": _net().snapshot()}


@app.post("/api/attack/{attack_name}")
def run_attack(attack_name: str):
    runners = {
        "impersonation": run_attack_impersonation,
        "sybil": run_attack_sybil_fake_reviews,
        "collusion": run_attack_cross_owner_collusion,
        "bad_work": run_attack_bad_work,
    }
    if attack_name not in runners:
        raise HTTPException(status_code=404, detail=f"Unknown attack '{attack_name}'")
    with _STATE_LOCK:
        net = _net()
        result = runners[attack_name](net)
        return {"result": result, "state": net.snapshot()}


@app.post("/api/ledger/tamper")
def tamper_ledger():
    with _STATE_LOCK:
        net = _net()
        if len(net.ledger._entries) < 2:
            raise HTTPException(status_code=400, detail="Need at least 2 entries to tamper")
        net.ledger._entries[1].summary = "TAMPERED_BY_ATTACKER"
        ok, detail = net.ledger.verify_integrity()
        return {"result": {"tampered_seq": 1, "integrity_ok": ok, "detail": detail}, "state": net.snapshot()}


@app.post("/api/agents/{agent_id}/status")
def set_status(agent_id: str, body: StatusBody):
    with _STATE_LOCK:
        net = _net()
        if agent_id not in net.registry:
            raise HTTPException(status_code=404, detail="Agent not found")
        try:
            st = AgentStatus(body.status.upper())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        res = net.set_agent_status(agent_id, st, reason=body.reason)
        return {"result": res, "state": net.snapshot()}


@app.post("/api/kill-switch")
def kill_switch():
    with _STATE_LOCK:
        _net().trigger_emergency_kill_switch(True)
        return _net().snapshot()


@app.post("/api/resume-all")
def resume_all():
    with _STATE_LOCK:
        _net().resume_all_agents()
        return _net().snapshot()


@app.get("/api/ledger/verify")
def verify_ledger():
    with _STATE_LOCK:
        ok, detail = _net().ledger.verify_integrity()
        return {"ok": ok, "detail": detail}
