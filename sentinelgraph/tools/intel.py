"""Threat-intel lookups and the agent tool registry.

Two independent reputation feeds are always consulted and cross-checked. One poisoned or wrong
feed can therefore never make an IP 'clean' on its own: disagreement is reported as a conflict,
and only agreement counts as a benign signal.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import httpx

from sentinelgraph.common.net import is_external  # noqa: F401  (re-exported)
from sentinelgraph.security.firewall import InjectionFirewall, Tool, ToolRegistry


class Feed:
    def __init__(self, name: str, data: dict) -> None:
        self.name = name
        self.data = data

    def lookup(self, ip: str) -> dict:
        return {"feed": self.name, "ip": ip, "found": ip in self.data, **self.data.get(ip, {})}


class AbuseIPDBFeed(Feed):  # pragma: no cover - network
    def lookup(self, ip: str) -> dict:
        r = httpx.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                      headers={"Key": os.environ["ABUSEIPDB_KEY"], "Accept": "application/json"}, timeout=10)
        d = r.json()["data"]
        return {"feed": "abuseipdb", "ip": ip, "found": True, "score": d["abuseConfidenceScore"], "tags": [d.get("usageType", "")]}


def _a_says(r: dict) -> str:
    if not r.get("found"):
        return "unknown"
    return "malicious" if r.get("score", 0) >= 50 else "benign" if r.get("score", 100) <= 10 else "unknown"


def _b_says(r: dict) -> str:
    if not r.get("found"):
        return "unknown"
    return "malicious" if r.get("malicious") else "benign"


def cross_check(a: dict, b: dict) -> dict:
    va, vb = _a_says(a), _b_says(b)
    if va == vb:
        verdict = va
    elif "unknown" in (va, vb):
        other = vb if va == "unknown" else va
        verdict = "malicious" if other == "malicious" else "unknown"   # one feed alone can't clear an IP
    else:
        verdict = "conflict"
    return {"ip": a["ip"], "verdict": verdict, "feeds": {a["feed"]: va, b["feed"]: vb},
            "tags": sorted(set(a.get("tags", [])) | set(b.get("tags", [])))}


def load_feeds(data_dir: Path) -> tuple[Feed, Feed]:
    a = Feed("feed_a", json.loads((data_dir / "threat_intel/feed_a.json").read_text()))
    b = Feed("feed_b", json.loads((data_dir / "threat_intel/feed_b.json").read_text()))
    return a, b


def build_registry(key: bytes, firewall: InjectionFirewall, feeds: tuple[Feed, Feed], store, graph, enforce: bool = True) -> ToolRegistry:
    reg = ToolRegistry(key, firewall, enforce=enforce)
    tools = [
        Tool("ti_feed_a", "Look up an IP address in reputation feed A. Returns score 0-100 and tags.", feeds[0].lookup, {"ip": "string"}),
        Tool("ti_feed_b", "Look up an IP address in reputation feed B. Returns malicious true/false and tags.", feeds[1].lookup, {"ip": "string"}),
        Tool("graph_new_edges", "List relationships of an entity that did not exist in the baseline period.", graph.new_edges, {"entity": "string"}),
        Tool("graph_blast_radius", "List hosts reachable from an entity within two hops.", graph.blast_radius, {"entity": "string"}),
        Tool("graph_attack_path", "Follow new relationships forward in time from an entity.", graph.attack_path, {"entity": "string"}),
        Tool("events_sql", "Run one read-only SELECT over the events_v view (max 200 rows).", store.query, {"sql": "string"}),
    ]
    for t in tools:
        reg.pin(t)          # in production pins come from the signed tools.lock committed to Git
    for t in tools:
        reg.register(t)
    reg.allow("enrich", {"ti_feed_a", "ti_feed_b", "graph_new_edges", "graph_blast_radius"})
    reg.allow("investigate", {"events_sql", "graph_attack_path", "graph_new_edges"})
    return reg
