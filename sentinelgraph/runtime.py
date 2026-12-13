"""Wires every component together. Used by the API, the CLI, the MCP server and the eval harness."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

from sentinelgraph.agents.graph import AgentDeps, build_graph, resume_incident, run_incident
from sentinelgraph.common.bus import MemoryBus
from sentinelgraph.common.schema import Alert, Event, Incident
from sentinelgraph.config import Settings, settings as default_settings
from sentinelgraph.detect.anomaly import FeedbackGuard, UEBAModel
from sentinelgraph.detect.heartbeat import Heartbeat
from sentinelgraph.detect.sigma import SigmaEngine, load_rules
from sentinelgraph.ingest.shipper import Shipper
from sentinelgraph.llm.providers import BaseLLM, make_llm
from sentinelgraph.pipeline.normalize import PARSERS
from sentinelgraph.pipeline.processor import StreamProcessor
from sentinelgraph.security.firewall import InjectionFirewall, OutputValidator
from sentinelgraph.security.signing import HashChainAudit
from sentinelgraph.store.events import EventStore, load_assets
from sentinelgraph.store.graph import GraphStore
from sentinelgraph.store.vectors import VectorStore, load_mitre
from sentinelgraph.tools.intel import build_registry, load_feeds
from sentinelgraph.triage.tiering import (
    AlertFolder, Allowlist, IncidentGrouper, PriorityQueue, RateLimiter, SemanticCache, TierRouter, TokenBudget,
)


def load_identities(data_dir) -> tuple[dict, dict]:
    import json

    p = data_dir / "identities.json"
    if not p.exists():
        return {}, {}
    roles = json.loads(p.read_text())["roles"]
    users = {m: r for r, d in roles.items() for m in d["members"]}
    return users, {r: tuple(d["expected_rules"]) for r, d in roles.items()}


@dataclass
class RunStats:
    alerts_raw: int = 0
    alerts_after_ratelimit: int = 0
    alerts_after_fold: int = 0
    incidents: int = 0
    by_tier: dict = field(default_factory=lambda: {0: 0, 1: 0, 2: 0, 3: 0})
    llm_tokens: int = 0
    est_cost_usd: float = 0.0
    agent_seconds: float = 0.0
    pending_approval: int = 0


class Runtime:
    def __init__(self, s: Settings | None = None, llm: BaseLLM | None = None) -> None:
        self.s = s or default_settings
        self.bus = MemoryBus()
        self.shipper = Shipper(self.bus, self.s.signing_key)
        self.store = EventStore(self.s.duckdb_path)
        self.graph = GraphStore()
        self.vectors = VectorStore()
        load_mitre(self.vectors, self.s.data_dir / "mitre/techniques.json")
        self.known_techniques = frozenset(d.id for d in self.vectors.docs)
        self.firewall = InjectionFirewall(enabled=self.s.firewall_enabled)
        self.sigma = SigmaEngine(load_rules(self.s.rules_dir))
        self.heartbeat = Heartbeat(monitored=set(self.s.always_on))
        self.processor = StreamProcessor(self.bus, self.s.signing_key, self.store, self.graph, self.sigma, self.heartbeat,
                                         self.firewall, verify=self.s.verify_signatures)
        self.processor.assets = load_assets(self.s.data_dir)
        self.ueba = UEBAModel()
        self.feedback_guard = FeedbackGuard(set(self.s.verified_analysts), enabled=self.s.feedback_guard_enabled)
        self.audit = HashChainAudit()
        self.allowlist = Allowlist()
        self.budget = TokenBudget(self.s.daily_token_budget)
        self.cache = SemanticCache()
        self.ratelimiter = RateLimiter(enabled=self.s.rate_limit_enabled)
        self.folder = AlertFolder()
        self.grouper = IncidentGrouper(ignore_values={"zeek-core"}, graph=self.graph)
        self.router = TierRouter(self.allowlist, self.budget, force_tier=self.s.force_tier)
        self.validator = OutputValidator(self.s.protected_assets, enabled=self.s.policy_gate_enabled)
        self.llm = llm or make_llm(self.s)
        idents, role_rules = load_identities(self.s.data_dir)
        self.registry = build_registry(self.s.signing_key, self.firewall, load_feeds(self.s.data_dir), self.store, self.graph)
        self.app = build_graph(AgentDeps(
            llm=self.llm, registry=self.registry, vectors=self.vectors, firewall=self.firewall, validator=self.validator,
            audit=self.audit, budget=self.budget, cache=self.cache, allowlist=self.allowlist,
            require_human=self.s.require_human_approval, known_techniques=self.known_techniques,
            identities=idents, role_rules=role_rules, crosscheck=self.s.crosscheck_enabled))
        self.incidents: dict[str, Incident] = {}
        self.pending: dict[str, dict] = {}
        self.stats = RunStats()
        self.events: list[Event] = []
        self._metrics()

    def _metrics(self) -> None:
        self.prom = CollectorRegistry()
        self.m_events = Counter("sg_events_total", "Normalized events accepted", registry=self.prom)
        self.m_alerts = Counter("sg_alerts_total", "Alerts raised", ["detector"], registry=self.prom)
        self.m_incidents = Counter("sg_incidents_total", "Incidents by tier and verdict", ["tier", "verdict"], registry=self.prom)
        self.m_tokens = Counter("sg_llm_tokens_total", "LLM tokens used", registry=self.prom)
        self.m_lag = Gauge("sg_bus_lag", "Messages waiting per topic", ["topic"], registry=self.prom)
        self.m_triage = Histogram("sg_triage_seconds", "Agent time per incident", ["tier"], registry=self.prom)
        self.m_injection = Counter("sg_injection_blocked_total", "Log fields quarantined by the firewall", registry=self.prom)

    # ------------------------------------------------------------------ bootstrap

    def bootstrap(self, baseline_records: list[tuple[str, str, dict]]) -> None:
        """Learn 'normal': graph baseline, UEBA model, heartbeat cadence. No alerts are triaged."""
        events = [PARSERS[t](p) for t, _, p in baseline_records]
        for e in events:
            if e.src_ip and not e.src_host:
                e.src_host = self.processor.assets.get(e.src_ip)
        events.sort(key=lambda e: e.time)
        for e in events:
            self.graph.add(e)
        self.graph.freeze_baseline()
        self.ueba.fit(events)
        for t, sender, p in sorted(baseline_records, key=lambda r: r[2]["_t"]):
            self.heartbeat.observe(sender, PARSERS[t](p).time)
            stream = f"{sender}|{t}"               # keep sequence numbers continuous
            self.shipper.seq[stream] += 1
            self.processor.seq.last[stream] = self.shipper.seq[stream]

    # ------------------------------------------------------------------ live

    def ingest(self, records: list[tuple[str, str, dict]]) -> None:
        self.shipper.ship_all(records)

    def detect(self) -> list[Alert]:
        for topic in self.bus.topics:
            self.m_lag.labels(topic).set(self.bus.lag(topic))
        events, alerts = self.processor.drain()
        self.events.extend(events)
        self.m_events.inc(len(events))
        if events:
            anomaly_alerts, _ = self.ueba.detect(events)
            alerts += anomaly_alerts
        self.m_injection.inc(self.processor.stats.injection_hits)
        for a in alerts:
            self.m_alerts.labels(a.detector).inc()
        return alerts

    def triage(self, alerts: list[Alert]) -> list[Incident]:
        st = self.stats
        st.alerts_raw += len(alerts)
        self.raw_alerts = list(alerts)
        alerts = sorted(alerts, key=lambda a: a.time)
        allowed = [a for a in alerts if self.ratelimiter.allow(a)]
        if alerts:
            allowed += self.ratelimiter.flood_alerts(alerts[-1].time)
        st.alerts_after_ratelimit += len(allowed)
        if self.s.grouping_enabled:
            folded = [a for a in (self.folder.fold(a) for a in allowed) if a]
            incidents = self.grouper.group(folded)
        else:   # red-team baseline: every alert is its own incident
            folded = allowed
            incidents = [IncidentGrouper().group([a])[0] for a in allowed]
        st.alerts_after_fold += len(folded)
        if self.s.priority_enabled:
            q = PriorityQueue()
            for inc in incidents:
                q.push(inc)
            order = [q.pop() for _ in range(len(q))]
        else:   # FIFO by time
            order = sorted(incidents, key=lambda i: i.created)
        self.processing_order = [i.incident_id for i in order]
        done = []
        for inc in order:
            tier, why = self.router.route(inc)
            t0 = time.perf_counter()
            result, pending = run_incident(self.app, inc, tier, why)
            dt = time.perf_counter() - t0
            st.agent_seconds += dt
            self.m_triage.labels(str(tier)).observe(dt)
            st.by_tier[tier] += 1
            st.incidents += 1
            st.llm_tokens += result.tokens
            st.est_cost_usd += sum(t.get("est_cost_usd", 0) for t in result.trace)
            self.m_tokens.inc(result.tokens)
            self.m_incidents.labels(str(tier), str(result.verdict.value if result.verdict else "none")).inc()
            self.incidents[result.incident_id] = result
            if pending:
                self.pending[result.incident_id] = pending
                st.pending_approval += 1
            done.append(result)
        return done

    def run(self, records: list[tuple[str, str, dict]]) -> list[Incident]:
        self.ingest(records)
        return self.triage(self.detect())

    def approve(self, incident_id: str, approved: bool, analyst: str, actions: list[str] | None = None) -> Incident:
        if incident_id not in self.pending:
            raise KeyError(f"{incident_id} is not awaiting approval")
        if analyst not in self.s.verified_analysts:
            raise PermissionError("only verified analysts can approve actions")
        pend = self.pending.pop(incident_id)
        chosen = actions if actions is not None else [f"{a['kind']}:{a['target']}" for a in pend["actions"]]
        inc = resume_incident(self.app, incident_id, {"approved": approved, "analyst": analyst, "actions": chosen})
        self.incidents[incident_id] = inc
        self.stats.pending_approval -= 1
        return inc

    def now(self) -> datetime | None:
        return self.events[-1].time if self.events else None
