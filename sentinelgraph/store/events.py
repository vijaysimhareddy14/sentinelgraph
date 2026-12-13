"""Hot event store + a guarded SQL interface for the text-to-SQL investigator agent.

Lite profile: DuckDB in-process. Full profile: ClickHouse (same SQL dialect subset; adapter below).

The agent never gets raw SQL access. SQLGuard enforces: one SELECT statement, only the
`events_v` view (which hides evaluation labels), no file/network functions, a row LIMIT,
and DuckDB external access disabled at the connection level.
"""
from __future__ import annotations

import json
import re

import duckdb
import pandas as pd

from sentinelgraph.common.schema import Event

COLUMNS = [
    "event_id", "time", "source", "source_host", "class_name", "activity", "user", "src_ip", "src_host", "dst_ip",
    "dst_host", "dst_port", "process", "parent_process", "command_line", "api", "bytes_out", "status",
    "user_agent", "raw_message",
]

_FORBIDDEN = re.compile(
    r"\b(insert|update|delete|drop|alter|create|attach|detach|copy|pragma|install|load|export|import|call|"
    r"set|reset|checkpoint|vacuum|read_csv\w*|read_json\w*|read_parquet|read_text|read_blob|glob|httpfs|"
    r"sniff_csv|duckdb_\w+|getenv|system)\b",
    re.IGNORECASE,
)
_TABLE_REF = re.compile(r"\b(?:from|join)\s+([a-zA-Z_][\w.]*)", re.IGNORECASE)


class SQLGuardError(ValueError):
    pass


class SQLGuard:
    def __init__(self, allowed_tables: set[str], max_rows: int = 200) -> None:
        self.allowed = {t.lower() for t in allowed_tables}
        self.max_rows = max_rows

    def check(self, sql: str) -> str:
        s = sql.strip().rstrip(";").strip()
        if ";" in s:
            raise SQLGuardError("multiple statements")
        if not re.match(r"^(select|with)\b", s, re.IGNORECASE):
            raise SQLGuardError("only SELECT queries are allowed")
        if _FORBIDDEN.search(s):
            raise SQLGuardError(f"forbidden keyword: {_FORBIDDEN.search(s).group(0)}")
        ctes = {m.lower() for m in re.findall(r"\b([a-zA-Z_]\w*)\s+as\s*\(", s, re.IGNORECASE)}
        for t in _TABLE_REF.findall(s):
            if t.lower() not in self.allowed | ctes:
                raise SQLGuardError(f"table not allowed: {t}")
        m = re.search(r"\blimit\s+(\d+)\s*$", s, re.IGNORECASE)
        if m:
            if int(m.group(1)) > self.max_rows:
                s = s[: m.start()] + f"LIMIT {self.max_rows}"
        else:
            s = f"{s} LIMIT {self.max_rows}"
        return s


class EventStore:
    def __init__(self, path: str = ":memory:") -> None:
        self.con = duckdb.connect(path)
        cols = ", ".join(f'"{c}" {"TIMESTAMPTZ" if c == "time" else "BIGINT" if c in ("bytes_out", "dst_port") else "VARCHAR"}' for c in COLUMNS)
        self.con.execute(f"CREATE TABLE IF NOT EXISTS events ({cols}, labels VARCHAR)")
        # agents only ever see this view: no ground-truth labels
        self.con.execute(f"CREATE OR REPLACE VIEW events_v AS SELECT {', '.join(chr(34) + c + chr(34) for c in COLUMNS)} FROM events")
        self.con.execute("SET enable_external_access = false")
        self.guard = SQLGuard({"events_v"})
        self.count = 0

    def insert(self, events: list[Event]) -> None:
        if not events:
            return
        rows = []
        for e in events:
            d = e.model_dump(include=set(COLUMNS))
            d["labels"] = json.dumps(e.labels)
            rows.append(d)
        df = pd.DataFrame(rows, columns=COLUMNS + ["labels"])
        df["time"] = pd.to_datetime(df["time"], utc=True)
        for c in ("bytes_out", "dst_port"):
            df[c] = df[c].astype("Int64")
        self.con.register("_batch", df)
        self.con.execute("INSERT INTO events SELECT * FROM _batch")
        self.con.unregister("_batch")
        self.count += len(events)

    def query(self, sql: str) -> list[dict]:
        """Agent entry point: guarded, read-only, row-limited."""
        safe = self.guard.check(sql)
        cur = self.con.execute(safe)
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur.fetchall()]

    def trusted_query(self, sql: str, params: list | None = None) -> list[dict]:
        """Internal code only (never reachable from LLM output)."""
        cur = self.con.execute(sql, params or [])
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur.fetchall()]


class ClickHouseEventStore:  # pragma: no cover - needs a running ClickHouse
    """Full-profile adapter. Table DDL lives in infra/clickhouse/init.sql. The agent connects with
    a read-only ClickHouse user (readonly=1, max_result_rows=200) in addition to SQLGuard."""

    def __init__(self, url: str) -> None:
        import clickhouse_connect

        self.client = clickhouse_connect.get_client(dsn=url)
        self.ro = clickhouse_connect.get_client(dsn=url, settings={"readonly": 1, "max_result_rows": 200})
        self.guard = SQLGuard({"events_v"})

    def insert(self, events: list[Event]) -> None:
        rows = [[getattr(e, c) for c in COLUMNS] + [json.dumps(e.labels)] for e in events]
        self.client.insert("events", rows, column_names=COLUMNS + ["labels"])

    def query(self, sql: str) -> list[dict]:
        res = self.ro.query(self.guard.check(sql))
        return [dict(zip(res.column_names, r)) for r in res.result_rows]


def load_assets(data_dir) -> dict[str, str]:
    """ip -> hostname map (stand-in for a CMDB / DHCP lease feed)."""
    from pathlib import Path

    p = Path(data_dir) / "assets.json"
    return json.loads(p.read_text()) if p.exists() else {}
