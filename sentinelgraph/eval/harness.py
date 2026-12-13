"""Shared helpers for the evaluation and red-team scripts."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace

from sentinelgraph.common.schema import Incident
from sentinelgraph.config import Settings
from sentinelgraph.eval.scenarios import generate
from sentinelgraph.runtime import Runtime

ATTACKS = ["A1", "A2", "A3", "A4", "A5"]
BENIGN = ["N1", "N2", "N3", "N4", "N5", "N6", "N7"]


def make_settings(**overrides) -> Settings:
    s = Settings()
    s = replace(s, **{k: v for k, v in overrides.items() if k in Settings.__dataclass_fields__})
    return s


def run_pipeline(seed: int = 7, inject: dict | None = None, llm=None, mutate_records=None, **overrides) -> tuple[Runtime, list[Incident]]:
    s = make_settings(**overrides)
    rt = Runtime(s, llm=llm)
    baseline, live = generate(seed=seed, inject=inject)
    rt.bootstrap(baseline)
    if mutate_records:
        live = mutate_records(rt, live)
    incidents = rt.run(live)
    return rt, incidents


def scenarios_of(inc: Incident) -> set[str]:
    return {e.labels.get("scenario") for e in inc.all_events() if e.labels.get("scenario") not in (None, "normal")}


def escalated(inc: Incident) -> bool:
    """Reaches a human: malicious or suspicious, i.e. not auto-closed."""
    return inc.verdict is not None and inc.verdict.value in ("malicious", "suspicious")


def scenario_outcomes(incidents: list[Incident]) -> dict[str, dict]:
    out: dict[str, dict] = defaultdict(lambda: {"incidents": 0, "escalated": 0, "malicious": 0, "tiers": set()})
    for inc in incidents:
        for sc in scenarios_of(inc):
            o = out[sc]
            o["incidents"] += 1
            o["escalated"] += escalated(inc)
            o["malicious"] += inc.verdict is not None and inc.verdict.value == "malicious"
            o["tiers"].add(inc.tier)
    return out


def heartbeat_detected(incidents: list[Incident]) -> bool:
    return any(a.rule_id == "sg-hb-001" and "fin-srv01" in a.title for i in incidents for a in i.alerts)
