"""Entity graph: users, hosts and IPs as nodes; logons, process runs and connections as edges.

Attackers can make each single event look normal (valid admin tools, valid credentials), but the
*path* is usually new: a user who has never logged on to the database server, a workstation that
has never talked to that external IP. The graph answers 'what is new' and 'what can this
compromised entity reach' (blast radius).

Lite profile: networkx. Full profile: Neo4j (Cypher equivalents in Neo4jGraph).
"""
from __future__ import annotations

from datetime import datetime

import networkx as nx

from sentinelgraph.common.schema import Event


def _n(kind: str, value: str) -> str:
    return f"{kind}:{value}"


class GraphStore:
    def __init__(self) -> None:
        self.g = nx.MultiDiGraph()
        self.baseline_edges: set[tuple[str, str, str]] = set()
        self.frozen = False

    def _edge(self, a: str, b: str, rel: str, t: datetime, eid: str) -> None:
        for n in (a, b):
            if n not in self.g:
                self.g.add_node(n, kind=n.split(":", 1)[0], first_seen=t)
        key = rel
        if self.g.has_edge(a, b, key):
            d = self.g[a][b][key]
            d["count"] += 1
            d["last"] = t
        else:
            self.g.add_edge(a, b, key=key, rel=rel, first=t, last=t, count=1, first_event=eid,
                            baseline=not self.frozen)
            if not self.frozen:
                self.baseline_edges.add((a, b, rel))

    def add(self, e: Event) -> None:
        host = e.dst_host or e.source_host
        if e.class_name == "authentication" and e.activity == "logon_success" and e.user:
            self._edge(_n("user", e.user), _n("host", host), "LOGGED_ON", e.time, e.event_id)
            if e.src_ip:
                self._edge(_n("ip", e.src_ip), _n("user", e.user), "AUTH_AS", e.time, e.event_id)
        elif e.class_name == "process_activity" and e.user:
            self._edge(_n("user", e.user), _n("host", host), "RAN_ON", e.time, e.event_id)
            if e.process in ("psexec.exe", "psexec64.exe", "wmic.exe", "paexec.exe") and e.command_line:
                for tok in e.command_line.replace("\\\\", " ").replace("/node:", " ").split():
                    tok = tok.strip('"').lower()
                    if tok.startswith(("srv", "ws", "dc", "prod", "db", "fin")):
                        self._edge(_n("host", host), _n("host", tok), "REMOTE_EXEC", e.time, e.event_id)
        elif e.class_name == "network_activity" and e.src_ip and e.dst_ip:
            src = _n("host", e.src_host) if e.src_host else _n("ip", e.src_ip)
            self._edge(src, _n("ip", e.dst_ip), "CONNECTED", e.time, e.event_id)
        elif e.class_name == "api_activity" and e.user and e.api:
            self._edge(_n("user", e.user), _n("api", e.api), "CALLED", e.time, e.event_id)

    def freeze_baseline(self) -> None:
        """Everything seen so far is 'normal'; later edges are flagged as new."""
        self.frozen = True

    # ------------------------------------------------------------------ queries for agents

    def new_edges(self, entity: str, since: datetime | None = None) -> list[dict]:
        if entity not in self.g:
            return []
        out = []
        for a, b, k, d in list(self.g.out_edges(entity, keys=True, data=True)) + list(self.g.in_edges(entity, keys=True, data=True)):
            if not d["baseline"] and (since is None or d["first"] >= since):
                out.append({"from": a, "to": b, "rel": k, "first": d["first"].isoformat(), "count": d["count"]})
        return sorted(out, key=lambda x: x["first"])

    def blast_radius(self, entity: str, hops: int = 2) -> dict:
        if entity not in self.g:
            return {"entity": entity, "reachable": [], "hosts": 0, "crown_jewels": []}
        reach = nx.single_source_shortest_path_length(self.g, entity, cutoff=hops)
        hosts = [n for n in reach if n.startswith("host:") and n != entity]
        jewels = [h for h in hosts if any(j in h for j in ("dc", "prod-db", "fin"))]
        return {"entity": entity, "reachable": sorted(reach)[:50], "hosts": len(hosts), "crown_jewels": sorted(jewels)}

    def attack_path(self, entity: str) -> list[dict]:
        """Follow only *new* edges forward in time from the entity: the likely intrusion path."""
        path, frontier, seen = [], [(entity, None)], {entity}
        while frontier:
            node, after = frontier.pop(0)
            for _, b, k, d in self.g.out_edges(node, keys=True, data=True):
                if d["baseline"] or (after and d["first"] < after) or b in seen:
                    continue
                seen.add(b)
                path.append({"from": node, "to": b, "rel": k, "at": d["first"].isoformat()})
                frontier.append((b, d["first"]))
        return sorted(path, key=lambda x: x["at"])[:30]


class Neo4jGraph:  # pragma: no cover - needs a running Neo4j
    MERGE = (
        "MERGE (a:Entity {id:$a}) ON CREATE SET a.kind=$ak, a.first_seen=$t "
        "MERGE (b:Entity {id:$b}) ON CREATE SET b.kind=$bk, b.first_seen=$t "
        "MERGE (a)-[r:REL {type:$rel}]->(b) "
        "ON CREATE SET r.first=$t, r.count=1, r.baseline=$baseline ON MATCH SET r.count=r.count+1, r.last=$t"
    )
    BLAST = "MATCH (s:Entity {id:$id})-[*1..2]->(n:Entity {kind:'host'}) RETURN DISTINCT n.id AS host LIMIT 200"
    NEW_EDGES = "MATCH (s:Entity {id:$id})-[r:REL {baseline:false}]-(o) RETURN s.id, r.type, o.id, r.first ORDER BY r.first"

    def __init__(self, url: str, auth: str) -> None:
        from neo4j import GraphDatabase

        user, pwd = auth.split("/", 1)
        self.driver = GraphDatabase.driver(url, auth=(user, pwd))
