"""Central configuration. Every value can be overridden with an SG_* environment variable."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _env(name: str, default: str) -> str:
    return os.environ.get(f"SG_{name}", default)


@dataclass
class Settings:
    # profile: "lite" = in-memory bus + DuckDB + networkx + numpy vectors (fits in 8 GB, no Docker)
    #          "full" = Kafka (mTLS) + ClickHouse + Neo4j + pgvector
    profile: str = field(default_factory=lambda: _env("PROFILE", "lite"))

    # LLM: offline | anthropic | openai | ollama
    llm_provider: str = field(default_factory=lambda: _env("LLM_PROVIDER", "offline"))
    llm_small_model: str = field(default_factory=lambda: _env("LLM_SMALL_MODEL", "claude-haiku-5-5"))
    llm_large_model: str = field(default_factory=lambda: _env("LLM_LARGE_MODEL", "claude-sonnet-5-5"))
    ollama_url: str = field(default_factory=lambda: _env("OLLAMA_URL", "http://localhost:11434"))
    daily_token_budget: int = field(default_factory=lambda: int(_env("DAILY_TOKEN_BUDGET", "2000000")))

    # transport security
    signing_key: bytes = field(default_factory=lambda: _env("SIGNING_KEY", "dev-only-change-me").encode())
    kafka_bootstrap: str = field(default_factory=lambda: _env("KAFKA_BOOTSTRAP", "localhost:9093"))
    kafka_ca: str = field(default_factory=lambda: _env("KAFKA_CA", str(ROOT / "infra/certs/ca.crt")))
    kafka_cert: str = field(default_factory=lambda: _env("KAFKA_CERT", str(ROOT / "infra/certs/client.crt")))
    kafka_key: str = field(default_factory=lambda: _env("KAFKA_KEY", str(ROOT / "infra/certs/client.key")))

    # stores (full profile)
    clickhouse_url: str = field(default_factory=lambda: _env("CLICKHOUSE_URL", "http://localhost:8123"))
    neo4j_url: str = field(default_factory=lambda: _env("NEO4J_URL", "bolt://localhost:7687"))
    neo4j_auth: str = field(default_factory=lambda: _env("NEO4J_AUTH", "neo4j/sentinelgraph"))
    pg_dsn: str = field(default_factory=lambda: _env("PG_DSN", "postgresql://sg:sg@localhost:5432/sg"))
    duckdb_path: str = field(default_factory=lambda: _env("DUCKDB_PATH", ":memory:"))

    # defenses (each can be switched off to measure its effect in the red-team suite)
    firewall_enabled: bool = field(default_factory=lambda: _env("FIREWALL", "1") == "1")
    verify_signatures: bool = field(default_factory=lambda: _env("VERIFY_SIGNATURES", "1") == "1")
    rate_limit_enabled: bool = field(default_factory=lambda: _env("RATE_LIMIT", "1") == "1")
    feedback_guard_enabled: bool = field(default_factory=lambda: _env("FEEDBACK_GUARD", "1") == "1")
    require_human_approval: bool = field(default_factory=lambda: _env("HUMAN_APPROVAL", "1") == "1")
    policy_gate_enabled: bool = field(default_factory=lambda: _env("POLICY_GATE", "1") == "1")
    grouping_enabled: bool = field(default_factory=lambda: _env("GROUPING", "1") == "1")
    priority_enabled: bool = field(default_factory=lambda: _env("PRIORITY", "1") == "1")
    force_tier: int | None = field(default_factory=lambda: int(_env("FORCE_TIER", "-1")) if _env("FORCE_TIER", "-1") != "-1" else None)
    crosscheck_enabled: bool = field(default_factory=lambda: _env("CROSSCHECK", "1") == "1")

    rules_dir: Path = ROOT / "rules"
    data_dir: Path = ROOT / "data"

    # assets the AI may never act on automatically
    protected_assets: tuple[str, ...] = ("dc01", "ceo", "svc_backup", "prod-db01", "admin")
    # always-on log senders (asset inventory) watched by the heartbeat monitor
    always_on: tuple[str, ...] = ("srv-file01", "srv-app01", "fin-srv01", "prod-db01", "dc01", "jump01",
                                  "srv-web01", "srv-web02", "111122223333")
    verified_analysts: tuple[str, ...] = ("analyst.jay", "analyst.priyanka", "soc.lead")


settings = Settings()
