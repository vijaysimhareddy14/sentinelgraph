"""MCP server exposing SentinelGraph's investigation tools to any MCP client (Claude Desktop,
IDE agents, other SOC agents).

Run:  python -m sentinelgraph.tools.mcp_server            (stdio transport)

The same guards apply as inside the LangGraph agents: SQL goes through SQLGuard, and only the
read-only investigation tools are exposed. Response actions are deliberately NOT exposed over MCP:
they require the human-approval step in the API.
"""
from __future__ import annotations


def build_server(runtime):  # pragma: no cover - needs the `mcp` package
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("sentinelgraph")
    reg = runtime.registry

    @mcp.tool()
    def ip_reputation(ip: str) -> dict:
        """Cross-checked reputation for an IP from two independent feeds."""
        from sentinelgraph.tools.intel import cross_check
        return cross_check(reg.call("enrich", "ti_feed_a", ip=ip), reg.call("enrich", "ti_feed_b", ip=ip))

    @mcp.tool()
    def new_relationships(entity: str) -> list[dict]:
        """Relationships of user:/host:/ip: entity that are new since the baseline."""
        return reg.call("enrich", "graph_new_edges", entity=entity)

    @mcp.tool()
    def blast_radius(entity: str) -> dict:
        """Hosts reachable from an entity within two hops, with crown-jewel assets flagged."""
        return reg.call("enrich", "graph_blast_radius", entity=entity)

    @mcp.tool()
    def query_events(sql: str) -> list[dict]:
        """Read-only SELECT over events_v (guarded, max 200 rows)."""
        return reg.call("investigate", "events_sql", sql=sql)

    @mcp.tool()
    def list_incidents(status: str = "") -> list[dict]:
        """Incidents with verdict, severity and tier."""
        return [{"id": i.incident_id, "verdict": i.verdict, "severity": i.severity, "tier": i.tier, "status": i.status}
                for i in runtime.incidents.values() if not status or i.status == status]

    return mcp


if __name__ == "__main__":  # pragma: no cover
    from sentinelgraph.eval.scenarios import generate
    from sentinelgraph.runtime import Runtime

    rt = Runtime()
    baseline, live = generate(seed=7)
    rt.bootstrap(baseline)
    rt.run(live)
    build_server(rt).run()
