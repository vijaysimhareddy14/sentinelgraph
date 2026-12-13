"""The LangGraph investigation workflow.

    router ─┬─ tier 0 ──────────────────────────────► fast_close ─────────────────────┐
            ├─ cache hit ───────────────────────────► cached ─────────────────────────┤
            └─► prepare ─► enrich ─┬─ tier 1 ─► rules_verdict ─┐                      │
                                   ├─ tier 2 ─────────────────►├► triage ─► critic ─┬─► plan ─► brief ─► approval ─► act ─► report
                                   └─ tier 3 ─► investigate ─► mitre ─┘     ▲       │   (interrupt: human)          ▲
                                                     ▲                       │       └──────────────────────────────┘
                                                     └──── low confidence ───┘

* prepare   sanitizes every event through the injection firewall and computes deterministic signals
* enrich    two-feed threat-intel cross-check + graph (new relationships, blast radius) via ToolRegistry
* investigate  text-to-SQL over the event store (SQLGuard) + attack-path following on the graph
* mitre     RAG over ATT&CK, constrained to retrieved candidates
* triage    LLM verdict (small model at tier 2, large at tier 3), strict JSON schema
* critic    consensus gate: the LLM alone can never declare an incident safe; loops back once if unsure
* plan      LLM proposes containment; OutputValidator blocks protected assets / targets not in evidence
* approval  LangGraph interrupt(): pauses the run (checkpointed) until an analyst approves via the API
* act       simulated SOAR actions, each written to the hash-chained audit log
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from sentinelgraph.agents import prompts
from sentinelgraph.common.schema import Incident, Severity, Verdict
from sentinelgraph.llm.providers import BaseLLM, LLMResult, OfflineLLM
from sentinelgraph.security.firewall import (
    SPOTLIGHT_RULE, InjectionFirewall, _decoded_payloads, MitreOut, OutputValidator, PlanOut, SQLOut, ToolRegistry, TriageOut, parse_json, spotlight,
)
from sentinelgraph.security.signing import HashChainAudit
from sentinelgraph.store.events import SQLGuardError
from sentinelgraph.store.vectors import VectorStore
from sentinelgraph.tools.intel import cross_check, is_external
from sentinelgraph.triage.tiering import Allowlist, SemanticCache, TokenBudget


class SOCState(TypedDict, total=False):
    incident: dict
    tier: int
    route_reason: str
    evidence: list[dict]
    signals: dict
    intel: list[dict]
    investigation: list[dict]
    triage: dict
    gate_note: str
    iterations: int
    plan: list[dict]
    decision: dict


@dataclass
class AgentDeps:
    llm: BaseLLM
    registry: ToolRegistry
    vectors: VectorStore
    firewall: InjectionFirewall
    validator: OutputValidator
    audit: HashChainAudit
    budget: TokenBudget
    cache: SemanticCache
    allowlist: Allowlist
    require_human: bool = True
    known_techniques: frozenset = frozenset()
    crosscheck: bool = True          # False = trust a single threat-intel feed (red-team baseline)
    identities: dict = None          # user -> role
    role_rules: dict = None          # role -> rule ids that are expected for that role


IDENTITY_RELS = {"LOGGED_ON", "RAN_ON", "REMOTE_EXEC", "AUTH_AS", "CALLED"}
_IP_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RX = re.compile(r"https?://[^\s'\")]+", re.IGNORECASE)


def extract_iocs(events) -> dict:
    """Pull IPs/URLs out of command lines, including base64/UTF-16 encoded PowerShell payloads."""
    ips, urls, decoded = set(), set(), []
    for e in events:
        for text in (e.command_line, e.raw_message):
            if not text:
                continue
            blobs = [text] + _decoded_payloads(text)
            decoded += blobs[1:]
            for b in blobs:
                ips |= {i for i in _IP_RX.findall(b) if is_external(i)}
                urls |= set(_URL_RX.findall(b))
    return {"ips": sorted(ips)[:10], "urls": sorted(urls)[:10], "decoded_commands": [d[:200] for d in decoded[:3]]}


def _merge_features(inc: Incident) -> dict:
    out: dict[str, float] = {}
    for a in inc.alerts:
        for k, v in a.details.get("features", {}).items():
            out[k] = max(out.get(k, 0.0), v)
    return out


def _inc(s: SOCState) -> Incident:
    return Incident.model_validate(s["incident"])


def _dump(inc: Incident) -> dict:
    return inc.model_dump(mode="json")


def build_graph(d: AgentDeps):
    def llm_call(inc: Incident, node: str, task: str, system: str, prompt: str, context: dict, tier: int) -> LLMResult:
        r = d.llm.complete(task=task, system=system, prompt=prompt, context=context, tier=tier)
        size = "large" if tier >= 3 else "small"
        inc.tokens += r.in_tokens + r.out_tokens
        d.budget.spend(inc.created.date().isoformat(), r.in_tokens + r.out_tokens)
        inc.trace.append({"node": node, "model": r.model, "in": r.in_tokens, "out": r.out_tokens,
                          "est_cost_usd": round(r.cost_usd(size), 6), "ms": round(r.latency_ms, 1)})
        return r

    def span(inc: Incident, node: str, t0: float, **extra) -> None:
        inc.trace.append({"node": node, "ms": round((time.perf_counter() - t0) * 1000, 1), **extra})

    # ------------------------------------------------------------------ nodes

    def router(s: SOCState) -> SOCState:
        inc = _inc(s)
        if s.get("tier") is None:
            raise ValueError("tier must be set by TierRouter before invoking the graph")
        if s["tier"] <= 2:
            hit = d.cache.get(inc)
            if hit:
                inc.trace.append({"node": "router", "cache": "hit"})
                return {"incident": _dump(inc), "triage": {**hit, "cached": True}}
        return {"incident": _dump(inc)}

    def route_after_router(s: SOCState) -> str:
        if s["tier"] == 0:
            return "fast_close"
        if s.get("triage", {}).get("cached"):
            return "cached"
        return "prepare"

    def fast_close(s: SOCState) -> SOCState:
        inc = _inc(s)
        entry = next((d.allowlist.matches(a) for a in inc.alerts if d.allowlist.matches(a)), {})
        inc.verdict, inc.confidence, inc.status = Verdict.benign, 0.99, "auto_closed"
        inc.summary = f"Auto-closed: matches allowlist ({entry.get('owner')}: {entry.get('reason')})."
        return {"incident": _dump(inc)}

    def cached(s: SOCState) -> SOCState:
        inc = _inc(s)
        t = s["triage"]
        inc.verdict, inc.confidence = Verdict(t["verdict"]), t["confidence"]
        inc.status = "auto_closed" if t["verdict"] == "benign" else "open"
        inc.summary = f"Verdict reused from a near-identical earlier incident: {t.get('reasoning', '')}"
        return {"incident": _dump(inc)}

    def prepare(s: SOCState) -> SOCState:
        t0 = time.perf_counter()
        inc = _inc(s)
        events = inc.all_events()[:40]
        evidence = []
        for e in events:
            clean, _ = d.firewall.sanitize(e)
            evidence.append(clean.model_dump(mode="json", exclude={"labels", "seq", "event_id"}, exclude_none=True))
        iocs = extract_iocs(inc.all_events())
        ext_ips = sorted({e.src_ip for e in inc.all_events() if is_external(e.src_ip)} |
                         {e.dst_ip for e in inc.all_events() if is_external(e.dst_ip)} |
                         {ip for ip in inc.entities.get("ip", []) if is_external(ip)} | set(iocs["ips"]))
        signals = {
            "max_sev_rank": inc.severity.rank,
            "n_detectors": len({a.detector for a in inc.alerts}),
            "n_rules": len({a.rule_id for a in inc.alerts}),
            "n_alerts": len(inc.alerts),
            "firewall_hit": int(any(a.detector == "firewall" for a in inc.alerts)),
            "anomaly": int(any(a.detector == "anomaly" for a in inc.alerts)),
            "allowlisted": int(all(d.allowlist.matches(a) for a in inc.alerts)),
            "external_success": int(any(e.activity == "logon_success" and is_external(e.src_ip) for e in inc.all_events())),
            "external_ips": ext_ips[:8],
            "iocs": iocs,
            "anomaly_features": _merge_features(inc),
        }
        span(inc, "prepare", t0, evidence=len(evidence))
        return {"incident": _dump(inc), "evidence": evidence, "signals": signals, "iterations": 0}

    def enrich(s: SOCState) -> SOCState:
        t0 = time.perf_counter()
        inc = _inc(s)
        sig = dict(s["signals"])
        intel = []
        for ip in sig["external_ips"][:5]:
            a = d.registry.call("enrich", "ti_feed_a", ip=ip)
            b = d.registry.call("enrich", "ti_feed_b", ip=ip)
            intel.append(cross_check(a, b) if d.crosscheck else cross_check(a, {**a, "feed": "feed_a(copy)"}))
        verdicts = [i["verdict"] for i in intel]
        sig["ti_malicious"] = int("malicious" in verdicts)
        sig["ti_benign"] = int(bool(verdicts) and all(v == "benign" for v in verdicts))
        sig["ti_conflict"] = int("conflict" in verdicts)
        new_edges, jewels = 0, set()
        for kind in ("user", "host"):
            for v in inc.entities.get(kind, [])[:4]:
                ent = f"{kind}:{v}"
                edges = d.registry.call("enrich", "graph_new_edges", entity=ent)
                # identity / lateral relationships only; new internet destinations are judged by threat intel
                new_edges += sum(1 for e in edges if e["rel"] in IDENTITY_RELS)
                br = d.registry.call("enrich", "graph_blast_radius", entity=ent)
                if kind == "user" and new_edges:
                    jewels |= set(br["crown_jewels"])
        sig["new_edges"], sig["crown_jewels"] = new_edges, sorted(jewels)
        # identity context from the IdP/HR system (trusted source, never from logs)
        users = inc.entities.get("user", [])
        roles = {u: d.identities.get(u) for u in users}
        expected = bool(users) and all(
            roles.get(a.entities.get("user")) and a.rule_id in d.role_rules.get(roles[a.entities.get("user")], ())
            for a in inc.alerts)
        sig["roles"] = {u: r for u, r in roles.items() if r}
        sig["role_expected"] = int(expected)
        span(inc, "enrich", t0, intel=len(intel), new_edges=new_edges)
        return {"incident": _dump(inc), "intel": intel, "signals": sig}

    def route_after_enrich(s: SOCState) -> str:
        return {1: "rules_verdict", 2: "triage"}.get(s["tier"], "investigate")

    def investigate(s: SOCState) -> SOCState:
        t0 = time.perf_counter()
        inc = _inc(s)
        active = {e.user for e in inc.all_events() if e.user and e.activity in ("logon_success", "process_start", "api_call")}
        ents = {**inc.entities, "user": sorted(inc.entities.get("user", []), key=lambda u: (u not in active, u))}
        ctx = {"entities": ents, "start": inc.alerts[0].time.isoformat(), "end": inc.alerts[-1].time.isoformat()}
        r = llm_call(inc, "investigate", "sql", prompts.SQL,
                     f"Incident entities: {inc.entities}\nFirst alert: {ctx['start']}\nLast alert: {ctx['end']}", ctx, s["tier"])
        results = list(s.get("investigation", []))
        try:
            queries = parse_json(r.text, SQLOut).queries
        except ValueError as e:
            queries, results = [], results + [{"error": str(e)}]
        for q in queries:
            try:
                rows = d.registry.call("investigate", "events_sql", sql=q)
                results.append({"sql": q, "rows": len(rows), "sample": [{k: str(v) for k, v in r.items()} for r in rows[:8]]})
            except SQLGuardError as e:
                results.append({"sql": q, "blocked": str(e)})
        for u in inc.entities.get("user", [])[:2]:
            path = d.registry.call("investigate", "graph_attack_path", entity=f"user:{u}")
            if path:
                results.append({"attack_path": f"user:{u}", "steps": path[:10]})
        span(inc, "investigate", t0, queries=len(queries))
        return {"incident": _dump(inc), "investigation": results}

    def mitre(s: SOCState) -> SOCState:
        inc = _inc(s)
        text = " ".join([a.title for a in inc.alerts] + [str(e.get("command_line", "")) + " " + str(e.get("process", "")) + " " + str(e.get("api", ""))
                                                        for e in s["evidence"][:15]])
        cands = [{"id": doc.id, "name": doc.meta["name"], "sim": round(sim, 3)} for doc, sim in d.vectors.search(text, k=6, kind="mitre")]
        sigma_tags = sorted({m for a in inc.alerts for m in a.mitre})
        wrapped, b = spotlight({"alerts": [a.title for a in inc.alerts][:15], "candidates": cands})
        r = llm_call(inc, "mitre", "mitre", prompts.MITRE.format(spotlight_rule=SPOTLIGHT_RULE.format(b=b)), wrapped,
                     {"candidates": cands, "sigma_tags": sigma_tags}, s["tier"])
        try:
            techs = parse_json(r.text, MitreOut).techniques
        except ValueError:
            techs = []
        allowed = set(sigma_tags) | {c["id"] for c in cands}
        inc.mitre = sorted({t.upper() for t in techs if t.upper() in allowed} | set(sigma_tags))
        return {"incident": _dump(inc)}

    def triage(s: SOCState) -> SOCState:
        t0 = time.perf_counter()
        inc = _inc(s)
        payload = {"alerts": [{"title": a.title, "detector": a.detector, "severity": a.severity.value, "count": a.count} for a in inc.alerts][:20],
                   "signals": s["signals"], "threat_intel": s.get("intel", []), "investigation": s.get("investigation", [])[-4:],
                   "events": s["evidence"]}
        wrapped, b = spotlight(payload)
        r = llm_call(inc, "triage", "triage", prompts.TRIAGE.format(spotlight_rule=SPOTLIGHT_RULE.format(b=b)), wrapped,
                     {"signals": s["signals"]}, s["tier"])
        try:
            out = parse_json(r.text, TriageOut).model_dump()
        except ValueError as e:
            out = {"verdict": "suspicious", "confidence": 0.3, "severity": inc.severity.value, "reasoning": f"model output rejected: {e}"}
        span(inc, "triage", t0, verdict=out["verdict"])
        return {"incident": _dump(inc), "triage": out}

    def rules_verdict(s: SOCState) -> SOCState:
        inc = _inc(s)
        out = OfflineLLM(gullible=False)._triage({"signals": s["signals"]}, False, "")
        return {"incident": _dump(inc), "triage": out}

    def critic(s: SOCState) -> SOCState:
        inc = _inc(s)
        t, sig = s["triage"], s["signals"]
        benign_signals = sig.get("ti_benign", 0) + sig.get("allowlisted", 0) + sig.get("role_expected", 0) + int(sig.get("new_edges", 0) == 0) \
            + int(not sig.get("anomaly")) + int(sig["max_sev_rank"] <= Severity.medium.rank)
        verdict, note = d.validator.gate_verdict(t["verdict"], inc.alerts, benign_signals)
        inc.verdict, inc.confidence = Verdict(verdict), t["confidence"] if verdict == t["verdict"] else 0.5
        inc.severity = max(inc.severity, Severity(t["severity"]), key=lambda x: x.rank) if verdict != "benign" else inc.severity
        inc.summary = t["reasoning"] + (f" [critic: {note}]" if note else "")
        inc.trace.append({"node": "critic", "llm_verdict": t["verdict"], "final": verdict, "note": note, "benign_signals": benign_signals})
        if verdict == "benign":
            inc.status = "auto_closed"
        if s["tier"] <= 2 and not t.get("cached"):
            d.cache.put(inc, {"verdict": verdict, "confidence": inc.confidence, "reasoning": t["reasoning"]})
        return {"incident": _dump(inc), "gate_note": note or "", "iterations": s.get("iterations", 0) + 1}

    def route_after_critic(s: SOCState) -> str:
        inc = _inc(s)
        if s["tier"] >= 3 and inc.confidence < 0.6 and s["iterations"] < 2 and inc.verdict != "benign":
            return "investigate"
        return "plan" if inc.verdict == "malicious" else "report"

    def plan(s: SOCState) -> SOCState:
        inc = _inc(s)
        events = inc.all_events()
        evidence_entities = {v.lower() for vs in inc.entities.values() for v in vs}
        evidence_entities |= {x.lower() for e in events for x in (e.user, e.src_ip, e.dst_ip, e.source_host, e.dst_host) if x}
        compromised = sorted({e.user for e in events if e.user and e.activity in ("logon_success", "process_start", "api_call")})[:4]
        pivots = sorted({e.source_host for e in events if e.process in ("psexec.exe", "wmic.exe", "paexec.exe")})[:3]
        bad_ips = [i["ip"] for i in s.get("intel", []) if i["verdict"] != "benign"]
        ctx = {"verdict": inc.verdict, "external_ips": bad_ips, "compromised_users": compromised, "pivot_hosts": pivots}
        wrapped, b = spotlight({"summary": inc.summary, "entities": inc.entities, "events": s["evidence"][:20], **ctx})
        r = llm_call(inc, "plan", "plan", prompts.PLAN.format(spotlight_rule=SPOTLIGHT_RULE.format(b=b)), wrapped, ctx, s["tier"])
        try:
            proposed = parse_json(r.text, PlanOut).actions
        except ValueError:
            proposed = []
        inc.actions = d.validator.gate_actions(proposed, evidence_entities)
        for a in inc.actions:
            if a.status.startswith("blocked"):
                d.audit.append("action_blocked_by_policy", {"incident": inc.incident_id, "kind": a.kind, "target": a.target, "why": a.status})
        return {"incident": _dump(inc)}

    def route_after_plan(s: SOCState) -> str:
        return "brief" if any(a["status"] == "proposed" for a in s["incident"]["actions"]) else "report"

    def approval(s: SOCState) -> SOCState:
        inc = _inc(s)
        pending = [a.model_dump() for a in inc.actions if a.status == "proposed"]
        if d.require_human:
            decision = interrupt({"incident_id": inc.incident_id, "verdict": inc.verdict, "summary": inc.summary, "actions": pending})
        else:
            decision = {"approved": True, "analyst": "auto-policy", "actions": [f"{a['kind']}:{a['target']}" for a in pending]}
        return {"decision": decision}

    def act(s: SOCState) -> SOCState:
        inc = _inc(s)
        dec = s["decision"]
        chosen = set(dec.get("actions", [])) if dec.get("approved") else set()
        for a in inc.actions:
            if a.status != "proposed":
                continue
            if f"{a.kind}:{a.target}" in chosen:
                a.status = "executed"   # SOAR integration point (firewall API, IdP, EDR); simulated here
                d.audit.append("action_executed", {"incident": inc.incident_id, "kind": a.kind, "target": a.target, "analyst": dec.get("analyst")})
            else:
                a.status = "rejected"
                d.audit.append("action_rejected", {"incident": inc.incident_id, "kind": a.kind, "target": a.target, "analyst": dec.get("analyst")})
        inc.status = "resolved"
        return {"incident": _dump(inc)}

    def _write_report(s: SOCState, inc: Incident) -> str:
        timeline: list[str] = []
        prev_key, count, first = None, 0, None
        for e in inc.all_events() + [None]:      # collapse bursts (e.g. 45 failed logons -> one line)
            key = None if e is None else (e.source_host, e.activity, e.process, e.api, e.src_ip if e.activity.startswith("logon") else e.dst_ip)
            if key != prev_key and prev_key is not None:
                what = first.api or first.command_line or (f"{first.src_ip or ''} -> {first.dst_ip or first.dst_host or ''}" if first.class_name != "process_activity" else first.activity)
                users = first.user or "-"
                timeline.append(f"{first.time:%Y-%m-%d %H:%M:%S} | {first.source_host if first.source != 'zeek' else (first.src_host or first.src_ip)} | "
                                f"{users} | {first.activity}{f' x{count}' if count > 1 else ''} | {str(what)[:90]}")
                count = 0
            if e is None:
                break
            if key != prev_key:
                first = e
            prev_key, count = key, count + 1
        timeline = timeline[:40]
        inc.timeline = timeline
        actions = "\n".join(f"- {a.kind} `{a.target}` -> **{a.status}** ({a.reason})" for a in inc.actions) or "- none"
        intel = "\n".join(f"- {i['ip']}: {i['verdict']} {i['feeds']}" for i in s.get("intel", [])) or "- n/a"
        iocs = s.get("signals", {}).get("iocs", {})
        decoded = "\n".join(f"- `{d[:160]}`" for d in iocs.get("decoded_commands", [])) or "- none"
        inv = "\n".join(f"- {x.get('sql', x.get('attack_path', ''))[:140]} -> {x.get('rows', len(x.get('steps', [])))} rows"
                        + (f" **BLOCKED: {x['blocked']}**" if "blocked" in x else "") for x in s.get("investigation", [])) or "- n/a"
        return (
            f"# Incident {inc.incident_id}: {inc.title}\n\n"
            f"**Verdict:** {inc.verdict.value if inc.verdict else '-'} (confidence {inc.confidence:.2f}) | **Severity:** {inc.severity.value} | "
            f"**Tier:** {s['tier']} | **Status:** {inc.status}\n\n"
            f"**MITRE ATT&CK:** {', '.join(inc.mitre) or '-'}\n\n## Summary\n{inc.summary}\n\n"
            f"## Alerts ({len(inc.alerts)})\n" + "\n".join(f"- [{a.detector}] {a.title} x{a.count}" for a in inc.alerts[:20]) +
            f"\n\n## Threat intel (two-feed cross-check)\n{intel}\n\n## Decoded payloads\n{decoded}\n\n"
            f"## Investigation queries\n{inv}\n\n## Response actions\n{actions}\n\n"
            "## Timeline\n```\n" + "\n".join(timeline) + "\n```\n"
        )

    def brief(s: SOCState) -> SOCState:
        """Draft report the analyst reads before approving (the run pauses right after this node)."""
        inc = _inc(s)
        inc.status = "awaiting_approval"
        inc.report = _write_report(s, inc)
        return {"incident": _dump(inc)}

    def report(s: SOCState) -> SOCState:
        inc = _inc(s)
        if inc.status in ("open", "awaiting_approval") and inc.verdict == "suspicious":
            inc.status = "open"
        draft = _write_report(s, inc)
        if s["tier"] >= 3 and d.llm.provider != "offline":
            r = llm_call(inc, "report", "report", prompts.REPORT, draft, {"draft": draft}, s["tier"])
            draft = draft.replace("## Summary\n", f"## Executive summary\n{r.text.strip()}\n\n## Analyst notes\n", 1)
        inc.report = draft
        d.audit.append("incident_closed_out", {"incident": inc.incident_id, "verdict": inc.verdict, "status": inc.status, "tier": s["tier"]})
        return {"incident": _dump(inc)}

    # ------------------------------------------------------------------ wiring

    g = StateGraph(SOCState)
    for name, fn in [("router", router), ("fast_close", fast_close), ("cached", cached), ("prepare", prepare), ("enrich", enrich),
                     ("investigate", investigate), ("mitre", mitre), ("triage", triage), ("rules_verdict", rules_verdict),
                     ("critic", critic), ("plan", plan), ("brief", brief), ("approval", approval), ("act", act), ("report", report)]:
        g.add_node(name, fn)
    g.add_edge(START, "router")
    g.add_conditional_edges("router", route_after_router, ["fast_close", "cached", "prepare"])
    g.add_edge("fast_close", "report")
    g.add_edge("cached", "report")
    g.add_edge("prepare", "enrich")
    g.add_conditional_edges("enrich", route_after_enrich, ["rules_verdict", "triage", "investigate"])
    g.add_edge("investigate", "mitre")
    g.add_edge("mitre", "triage")
    g.add_edge("rules_verdict", "critic")
    g.add_edge("triage", "critic")
    g.add_conditional_edges("critic", route_after_critic, ["investigate", "plan", "report"])
    g.add_conditional_edges("plan", route_after_plan, ["brief", "report"])
    g.add_edge("brief", "approval")
    g.add_edge("approval", "act")
    g.add_edge("act", "report")
    g.add_edge("report", END)
    return g.compile(checkpointer=InMemorySaver())


def run_incident(app, inc: Incident, tier: int, reason: str) -> tuple[Incident, dict | None]:
    """Runs the graph for one incident. Returns (incident, pending_interrupt_payload_or_None)."""
    inc.tier = tier
    cfg = {"configurable": {"thread_id": inc.incident_id}}
    out = app.invoke({"incident": _dump(inc), "tier": tier, "route_reason": reason}, cfg)
    pending = out.get("__interrupt__")
    result = Incident.model_validate(out["incident"])
    if pending:
        result.status = "awaiting_approval"
        return result, pending[0].value
    return result, None


def resume_incident(app, incident_id: str, decision: dict) -> Incident:
    from langgraph.types import Command

    out = app.invoke(Command(resume=decision), {"configurable": {"thread_id": incident_id}})
    return Incident.model_validate(out["incident"])


def graph_mermaid(app) -> str:
    return app.get_graph().draw_mermaid()
