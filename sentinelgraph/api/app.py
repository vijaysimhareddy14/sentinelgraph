"""REST API + dashboard.

    uvicorn sentinelgraph.api.app:app --reload        (SG_DEMO=1 loads a demo dataset at startup)

Endpoints
  GET  /                              dashboard
  GET  /api/stats                     pipeline, triage, cost and defense counters
  GET  /api/incidents                 list (filters: status, verdict)
  GET  /api/incidents/{id}            full incident: alerts, report, agent trace, actions
  POST /api/incidents/{id}/decision   analyst approves/rejects proposed actions (resumes the LangGraph run)
  POST /api/ingest                    signed log messages from shippers
  POST /api/process                   run detection + triage on everything ingested so far
  POST /api/demo                      load the synthetic scenario (optionally with a prompt-injection payload)
  GET  /api/audit/verify              verify the hash-chained audit log
  GET  /api/agent-graph               Mermaid source of the LangGraph workflow
  GET  /metrics                       Prometheus
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from prometheus_client import generate_latest
from pydantic import BaseModel

from sentinelgraph.agents.graph import graph_mermaid
from sentinelgraph.common.bus import TOPICS
from sentinelgraph.eval.scenarios import generate
from sentinelgraph.runtime import Runtime

@asynccontextmanager
async def lifespan(_app):
    if os.environ.get("SG_DEMO") == "1":
        load_demo(DemoRequest())
    yield


app = FastAPI(title="SentinelGraph", version="0.1.0", lifespan=lifespan)
_lock = Lock()
state: dict = {"rt": None}
API_KEY = os.environ.get("SG_API_KEY", "dev-key")
DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard" / "index.html"


def rt() -> Runtime:
    if state["rt"] is None:
        state["rt"] = Runtime()
    return state["rt"]


class Decision(BaseModel):
    approved: bool
    analyst: str
    actions: list[str] | None = None


class SignedMessage(BaseModel):
    topic: str
    msg: dict


class DemoRequest(BaseModel):
    seed: int = 7
    inject_scenario: str | None = None
    inject_payload: str | None = None


def _summary(i) -> dict:
    return {"id": i.incident_id, "created": i.created, "severity": i.severity, "tier": i.tier, "status": i.status,
            "verdict": i.verdict, "confidence": i.confidence, "alerts": len(i.alerts), "mitre": i.mitre,
            "entities": i.entities, "title": i.title, "tokens": i.tokens,
            "pending_actions": sum(a.status == "proposed" for a in i.actions)}


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return DASHBOARD.read_text()


@app.get("/health")
def health() -> dict:
    return {"ok": True}


@app.get("/api/stats")
def stats() -> dict:
    r = rt()
    p = r.processor.stats
    ok, bad = r.audit.verify()
    return {
        "pipeline": {"received": p.received, "accepted": p.accepted, "bad_signature": p.bad_signature, "sequence_anomalies": p.seq_anomalies,
                     "duplicates": p.duplicates, "pii_masked": p.pii_masked, "injection_hits": p.injection_hits,
                     "events_per_sec": round(p.events_per_sec), "by_source": dict(p.by_source)},
        "triage": {**r.stats.__dict__, "by_tier": r.stats.by_tier, "cache_hits": r.cache.hits, "folded": r.folder.folded},
        "defenses": {"firewall_quarantined": r.firewall.stats["quarantined"], "actions_blocked": r.validator.blocked[-20:],
                     "tool_rejections": r.registry.rejected},
        "audit": {"records": len(r.audit.records), "chain_ok": ok, "first_bad": bad},
        "lag": {t: r.bus.lag(t) for t in TOPICS["raw"]},
    }


@app.get("/api/incidents")
def incidents(status: str | None = None, verdict: str | None = None) -> list[dict]:
    items = [i for i in rt().incidents.values() if (not status or i.status == status) and (not verdict or (i.verdict and i.verdict.value == verdict))]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return [_summary(i) for i in sorted(items, key=lambda i: (i.status != "awaiting_approval", order[i.severity.value], i.created))]


@app.get("/api/incidents/{incident_id}")
def incident(incident_id: str) -> dict:
    i = rt().incidents.get(incident_id)
    if not i:
        raise HTTPException(404, "not found")
    d = i.model_dump(mode="json")
    for a in d["alerts"]:
        for e in a["evidence"]:
            e.pop("labels", None)   # never expose evaluation ground truth
    return d


@app.post("/api/incidents/{incident_id}/decision")
def decide(incident_id: str, body: Decision, x_api_key: str = Header(default="")) -> dict:
    if x_api_key != API_KEY:
        raise HTTPException(401, "bad api key")
    with _lock:
        try:
            inc = rt().approve(incident_id, body.approved, body.analyst, body.actions)
        except KeyError as e:
            raise HTTPException(409, str(e))
        except PermissionError as e:
            raise HTTPException(403, str(e))
    return _summary(inc)


@app.post("/api/ingest")
def ingest(messages: list[SignedMessage]) -> dict:
    r = rt()
    for m in messages:
        if m.topic not in TOPICS["raw"]:
            raise HTTPException(400, f"unknown topic {m.topic}")
        r.bus.publish(m.topic, m.msg)     # signature + sequence are verified by the processor
    return {"queued": len(messages)}


@app.post("/api/process")
def process() -> dict:
    with _lock:
        incs = rt().triage(rt().detect())
    return {"incidents": len(incs)}


@app.post("/api/demo")
def load_demo(req: DemoRequest) -> dict:
    with _lock:
        state["rt"] = Runtime()
        inject = {req.inject_scenario: req.inject_payload} if req.inject_scenario and req.inject_payload else None
        baseline, live = generate(seed=req.seed, inject=inject)
        state["rt"].bootstrap(baseline)
        incs = state["rt"].run(live)
    return {"incidents": len(incs), "events": state["rt"].processor.stats.accepted}


@app.get("/api/audit/verify")
def audit_verify() -> dict:
    ok, bad = rt().audit.verify()
    return {"ok": ok, "first_bad_record": bad, "records": len(rt().audit.records)}


@app.get("/api/agent-graph", response_class=PlainTextResponse)
def agent_graph() -> str:
    return graph_mermaid(rt().app)


@app.get("/metrics")
def metrics() -> Response:
    return Response(generate_latest(rt().prom), media_type="text/plain; version=0.0.4")
