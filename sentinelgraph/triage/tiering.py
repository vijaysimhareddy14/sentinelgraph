"""Load and cost control between detection and the (expensive) LLM agents.

Flow for every alert:
  RateLimiter (per source, token bucket)   -> stops one noisy/hostile source from flooding the queue
  AlertFolder (dedupe identical alerts)    -> 500 identical alerts become 1 alert with count=500
  IncidentGrouper (entity overlap)         -> related alerts become one incident
  PriorityQueue (severity-first)           -> critical work is never stuck behind noise
  TierRouter                               -> decides how much AI each incident gets
     tier 0: auto-close known noise (allowlist)                 cost 0
     tier 1: deterministic rules + ML only                      cost 0
     tier 2: small/cheap LLM, single triage call                low
     tier 3: large LLM + full LangGraph investigation           high, only for real threats
  SemanticCache                            -> near-identical incidents reuse an earlier verdict (never tier 3)
  TokenBudget                              -> daily budget; when exhausted tier 3 degrades to tier 2
"""
from __future__ import annotations

import heapq
import itertools
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import numpy as np

from sentinelgraph.common.schema import Alert, Incident, Severity
from sentinelgraph.store.vectors import VectorStore


class RateLimiter:
    """Token bucket per (source entity). Excess alerts are not discarded silently: they are folded
    into a single 'flood' meta-alert, because a flood is itself a signal."""

    def __init__(self, rate_per_min: float = 30, burst: int = 60, enabled: bool = True) -> None:
        self.rate = rate_per_min / 60
        self.burst = burst
        self.enabled = enabled
        self.state: dict[str, tuple[float, float]] = {}
        self.suppressed: dict[str, int] = defaultdict(int)

    def allow(self, a: Alert) -> bool:
        if not self.enabled or a.severity.rank >= Severity.critical.rank:
            return True
        key = a.entities.get("ip") or a.entities.get("host") or "?"
        t = a.time.timestamp()
        tokens, last = self.state.get(key, (self.burst, t))
        tokens = min(self.burst, tokens + (t - last) * self.rate)
        if tokens >= 1:
            self.state[key] = (tokens - 1, t)
            return True
        self.state[key] = (tokens, t)
        self.suppressed[key] += 1
        return False

    def flood_alerts(self, now: datetime, min_count: int = 100) -> list[Alert]:
        out = []
        for key, n in self.suppressed.items():
            if n >= min_count:
                out.append(Alert(time=now, detector="ratelimit", rule_id="sg-flood-001",
                                 title=f"Alert flood from {key}: {n} alerts rate-limited (possible distraction)",
                                 severity=Severity.medium, mitre=["T1499"], entities={"ip" if key[0].isdigit() else "host": key},
                                 count=n))
        self.suppressed.clear()
        return out


class AlertFolder:
    def __init__(self, window_s: int = 900) -> None:
        self.window = window_s
        self.open: dict[str, Alert] = {}
        self.folded = 0

    def fold(self, a: Alert) -> Alert | None:
        sig = a.signature()
        prev = self.open.get(sig)
        if prev and (a.time - prev.time).total_seconds() <= self.window:
            prev.count += a.count
            prev.event_ids = (prev.event_ids + a.event_ids)[-200:]
            self.folded += 1
            return None
        self.open[sig] = a
        return a


class IncidentGrouper:
    """Union-find over shared entities within a time window -> one incident per attack chain."""

    LINK_RELS = {"REMOTE_EXEC", "LOGGED_ON", "RAN_ON"}
    LONG_WINDOW_DETECTORS = {"heartbeat", "integrity"}   # silence is noticed long after the intrusion

    def __init__(self, window_s: int = 4 * 3600, ignore_values: set[str] | None = None, graph=None) -> None:
        self.window = window_s
        self.ignore = ignore_values or set()
        self.graph = graph

    def _keys(self, a: Alert) -> set[str]:
        keys = {f"{k}:{v}" for k, v in a.entities.items() if v not in self.ignore}
        if self.graph is None:
            return keys
        g = self.graph.g
        extra = set()
        for node in [k for k in keys if k.startswith(("host:", "user:"))]:
            if node not in g:
                continue
            for u, v, d in list(g.out_edges(node, data=True)) + list(g.in_edges(node, data=True)):
                if d["baseline"] or d["rel"] not in self.LINK_RELS:
                    continue
                if abs((d["first"] - a.time).total_seconds()) <= self.window:
                    extra.add(v if u == node else u)
        return keys | extra

    def group(self, alerts: list[Alert]) -> list[Incident]:
        alerts = sorted(alerts, key=lambda a: a.time)
        parent = list(range(len(alerts)))

        def find(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        last_seen: dict[str, tuple[int, datetime]] = {}
        for i, a in enumerate(alerts):
            window = 24 * 3600 if a.detector in self.LONG_WINDOW_DETECTORS else self.window
            for key in self._keys(a):
                if key in last_seen and (a.time - last_seen[key][1]).total_seconds() <= window:
                    parent[find(i)] = find(last_seen[key][0])
                last_seen[key] = (i, a.time)
        groups: dict[int, list[Alert]] = defaultdict(list)
        for i, a in enumerate(alerts):
            groups[find(i)].append(a)
        incidents = []
        for members in groups.values():
            ents: dict[str, set] = defaultdict(set)
            for a in members:
                for k, v in a.entities.items():
                    ents[k].add(v)
            inc = Incident(created=members[0].time, alerts=members,
                           entities={k: sorted(v) for k, v in ents.items()},
                           severity=max((a.severity for a in members), key=lambda s: s.rank),
                           mitre=sorted({m for a in members for m in a.mitre}))
            incidents.append(inc)
        return incidents


class PriorityQueue:
    def __init__(self) -> None:
        self.h: list = []
        self.c = itertools.count()

    def push(self, inc: Incident) -> None:
        detectors = len({a.detector for a in inc.alerts})
        prio = -(inc.severity.rank * 10 + detectors * 3 + min(len(inc.alerts), 10))
        heapq.heappush(self.h, (prio, next(self.c), inc))

    def pop(self) -> Incident | None:
        return heapq.heappop(self.h)[2] if self.h else None

    def __len__(self) -> int:
        return len(self.h)


@dataclass
class Allowlist:
    """Known, documented noise. Every entry needs an owner and a reason (reviewed like code)."""

    entries: list[dict] = field(default_factory=lambda: [
        {"rule_id": "*", "ip": "203.0.113.50", "owner": "vuln-mgmt", "reason": "Weekly authenticated Qualys scan"},
        {"rule_id": ["sg-lat-001", "ueba-iforest"], "user": "svc_deploy", "host_prefix": "jump", "owner": "it-ops",
         "reason": "PsExec software deployment from jump host"},
    ])

    def matches(self, a: Alert) -> dict | None:
        for e in self.entries:
            rid = e["rule_id"]
            if rid != "*" and a.rule_id not in (rid if isinstance(rid, list) else [rid]):
                continue
            if "ip" in e and a.entities.get("ip") != e["ip"]:
                continue
            if "user" in e and a.entities.get("user") != e["user"]:
                continue
            if "host_prefix" in e and not any(ev.source_host.startswith(e["host_prefix"]) for ev in a.evidence):
                continue
            return e
        return None


class TokenBudget:
    def __init__(self, daily_tokens: int) -> None:
        self.daily = daily_tokens
        self.used: dict[str, int] = defaultdict(int)

    def remaining(self, day: str) -> int:
        return self.daily - self.used[day]

    def spend(self, day: str, n: int) -> None:
        self.used[day] += n


class SemanticCache:
    def __init__(self, store: VectorStore | None = None, threshold: float = 0.97) -> None:
        self.vs = store or VectorStore(n_features=2**14)
        self.threshold = threshold
        self.keys: list[str] = []
        self.values: list[dict] = []
        self.hits = 0
        self.mat = None

    @staticmethod
    def key(inc: Incident) -> str:
        rules = " ".join(sorted({a.rule_id for a in inc.alerts}))
        ents = " ".join(sorted(f"{k}={v}" for k, vs in inc.entities.items() for v in vs))
        return f"{rules} | {ents} | n={min(len(inc.alerts), 5)}"

    def get(self, inc: Incident) -> dict | None:
        if inc.severity.rank >= Severity.high.rank or self.mat is None:
            return None
        q = self.vs.embed([self.key(inc)])
        sims = (self.mat @ q.T).toarray().ravel()
        i = int(np.argmax(sims))
        if sims[i] >= self.threshold:
            self.hits += 1
            return self.values[i]
        return None

    def put(self, inc: Incident, value: dict) -> None:
        if inc.severity.rank >= Severity.high.rank:
            return
        self.keys.append(self.key(inc))
        self.values.append(value)
        self.mat = self.vs.embed(self.keys)


class TierRouter:
    def __init__(self, allowlist: Allowlist, budget: TokenBudget, crown_jewels: tuple[str, ...] = ("dc", "prod-db", "fin"),
                 force_tier: int | None = None) -> None:
        self.force = force_tier
        self.allow = allowlist
        self.budget = budget
        self.jewels = crown_jewels
        self.counts = defaultdict(int)

    def route(self, inc: Incident) -> tuple[int, str]:
        if self.force is not None:
            return self._r(self.force, "forced (benchmark)")
        if all(self.allow.matches(a) for a in inc.alerts):
            return self._r(0, "all alerts match documented allowlist entries")
        detectors = {a.detector for a in inc.alerts}
        hosts = inc.entities.get("host", [])
        jewel = any(any(j in h for j in self.jewels) for h in hosts)
        sev = inc.severity.rank
        if sev <= Severity.low.rank and len(detectors) == 1 and not jewel:
            return self._r(1, "single low-severity detector, no crown-jewel asset")
        big = sev >= Severity.high.rank or len(detectors) >= 2 or jewel or "firewall" in detectors
        if big:
            day = inc.created.date().isoformat()
            if self.budget.remaining(day) < 20_000:
                return self._r(2, "token budget nearly exhausted: degraded from tier 3")
            return self._r(3, "high severity / multiple detectors / crown jewel")
        return self._r(2, "medium severity single detector")

    def _r(self, tier: int, why: str) -> tuple[int, str]:
        self.counts[tier] += 1
        return tier, why

    def ignore_values(self) -> set[str]:
        return set()
