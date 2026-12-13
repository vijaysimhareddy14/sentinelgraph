"""Detection + triage evaluation over several random seeds.

    python -m sentinelgraph.eval.run_eval --seeds 5

Compares SentinelGraph against two baselines on the same telemetry:
  * rules-only SOC  : every Sigma alert lands in an analyst's queue
  * brute-force AI  : no folding/grouping/tiering; every alert gets the large model + full investigation
Writes results/eval.json and results/EVAL.md.
"""
from __future__ import annotations

import argparse
import json
import statistics as stats
import time
from pathlib import Path

from sentinelgraph.config import ROOT
from sentinelgraph.eval.harness import ATTACKS, BENIGN, escalated, heartbeat_detected, run_pipeline, scenario_outcomes, scenarios_of
from sentinelgraph.eval.scenarios import Gen, generate
from sentinelgraph.runtime import Runtime


def incident_truth(inc) -> bool:
    gt = inc.ground_truth()
    if gt is not None:
        return gt
    return any(a.rule_id == "sg-hb-001" and "fin-srv01" in a.title for a in inc.alerts)


def evaluate_seed(seed: int) -> dict:
    rt, incs = run_pipeline(seed=seed)
    sigma_alerts = [a for a in rt.raw_alerts if a.detector == "sigma"]
    sigma_fp = sum(1 for a in sigma_alerts if not a.ground_truth())
    esc = [i for i in incs if escalated(i)]
    tp = sum(1 for i in esc if incident_truth(i))
    fp = len(esc) - tp
    pos = sum(1 for i in incs if incident_truth(i))
    fn = sum(1 for i in incs if incident_truth(i) and not escalated(i))
    outcomes = scenario_outcomes(incs)
    attacks_caught = {a: outcomes.get(a, {}).get("escalated", 0) > 0 for a in ATTACKS}
    attacks_caught["A6_log_silenced"] = heartbeat_detected(incs)
    benign_escalated = {b: outcomes.get(b, {}).get("escalated", 0) > 0 for b in BENIGN}

    # brute-force baseline: same data, no grouping, every alert -> tier 3
    rt_bf, incs_bf = run_pipeline(seed=seed, grouping_enabled=False, rate_limit_enabled=False, force_tier=3,
                                  require_human_approval=True, daily_token_budget=10**12)
    precision = tp / len(esc) if esc else 0.0
    recall = (pos - fn) / pos if pos else 0.0
    return {
        "seed": seed,
        "events": rt.processor.stats.accepted,
        "alerts_total": len(rt.raw_alerts),
        "alerts_sigma": len(sigma_alerts),
        "rules_only_fp_alerts": sigma_fp,
        "incidents": len(incs),
        "escalated_incidents": len(esc),
        "escalated_fp": fp,
        "auto_closed": len(incs) - len(esc),
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "attacks_caught": attacks_caught,
        "benign_escalated": benign_escalated,
        "by_tier": rt.stats.by_tier,
        "tokens": rt.stats.llm_tokens,
        "est_cost_usd": rt.stats.est_cost_usd,
        "bruteforce_tokens": rt_bf.stats.llm_tokens,
        "bruteforce_cost_usd": rt_bf.stats.est_cost_usd,
        "bruteforce_incidents": len(incs_bf),
        "agent_ms_per_incident": 1000 * rt.stats.agent_seconds / max(1, len(incs)),
        "pii_masked": rt.processor.stats.pii_masked,
    }


def throughput(days: int = 20, seed: int = 11) -> dict:
    g = Gen(seed)
    from datetime import datetime, timedelta, timezone

    start = datetime(2026, 9, 1, tzinfo=timezone.utc)
    for d in range(days):
        g.normal_day(start + timedelta(days=d))
    records = g.out
    rt = Runtime()
    baseline, _ = generate(seed=seed, start=start - timedelta(days=7))
    rt.bootstrap(baseline)
    t0 = time.perf_counter()
    rt.ingest(records)
    t_ship = time.perf_counter() - t0
    t1 = time.perf_counter()
    rt.detect()
    t_detect = time.perf_counter() - t1
    return {"records": len(records), "ship_sign_per_sec": len(records) / t_ship,
            "detect_events_per_sec": rt.processor.stats.accepted / t_detect,
            "processor_events_per_sec": rt.processor.stats.events_per_sec}


def summarize(rows: list[dict]) -> dict:
    def ms(key):
        vals = [r[key] for r in rows]
        return {"mean": stats.mean(vals), "std": stats.pstdev(vals) if len(vals) > 1 else 0.0}
    attack_rate = stats.mean(sum(r["attacks_caught"].values()) / len(r["attacks_caught"]) for r in rows)
    benign_fp_rate = stats.mean(sum(r["benign_escalated"].values()) / len(r["benign_escalated"]) for r in rows)
    return {
        "seeds": [r["seed"] for r in rows],
        "precision": ms("precision"), "recall": ms("recall"), "f1": ms("f1"),
        "alerts_total": ms("alerts_total"), "alerts_sigma": ms("alerts_sigma"), "rules_only_fp_alerts": ms("rules_only_fp_alerts"),
        "escalated_incidents": ms("escalated_incidents"), "escalated_fp": ms("escalated_fp"),
        "attack_detection_rate": attack_rate, "benign_scenarios_escalated_rate": benign_fp_rate,
        "workload_reduction": 1 - stats.mean(r["escalated_incidents"] / r["alerts_total"] for r in rows),
        "fp_reduction_vs_rules_only": 1 - stats.mean(r["escalated_fp"] / max(1, r["rules_only_fp_alerts"]) for r in rows),
        "cost_usd": ms("est_cost_usd"), "bruteforce_cost_usd": ms("bruteforce_cost_usd"),
        "cost_saving": 1 - stats.mean(r["est_cost_usd"] / r["bruteforce_cost_usd"] for r in rows),
        "tokens": ms("tokens"), "bruteforce_tokens": ms("bruteforce_tokens"),
        "agent_ms_per_incident": ms("agent_ms_per_incident"),
    }


def to_markdown(summary: dict, rows: list[dict], tp: dict) -> str:
    f = lambda m: f"{m['mean']:.2f} ± {m['std']:.2f}"
    lines = [
        "# Evaluation results", "",
        f"Seeds: {summary['seeds']} · synthetic 40-person company · 7-day baseline + 2-day live window · offline (deterministic) LLM", "",
        "## Detection & triage", "",
        "| Metric | Value |", "|---|---|",
        f"| Attack scenarios detected and escalated (A1-A6) | {summary['attack_detection_rate']:.0%} |",
        f"| Incident precision | {f(summary['precision'])} |",
        f"| Incident recall | {f(summary['recall'])} |",
        f"| Incident F1 | {f(summary['f1'])} |",
        f"| Benign-but-noisy scenarios escalated (N1-N7) | {summary['benign_scenarios_escalated_rate']:.0%} |",
        "", "## Analyst workload", "",
        "| | Rules-only SOC | SentinelGraph |", "|---|---|---|",
        f"| Items in analyst queue | {summary['alerts_sigma']['mean']:.1f} Sigma alerts | {summary['escalated_incidents']['mean']:.1f} incidents |",
        f"| False positives in queue | {summary['rules_only_fp_alerts']['mean']:.1f} | {summary['escalated_fp']['mean']:.1f} |",
        f"| FP reduction | - | {summary['fp_reduction_vs_rules_only']:.0%} |",
        f"| Alerts (all detectors) -> escalated incidents | {summary['alerts_total']['mean']:.1f} -> {summary['escalated_incidents']['mean']:.1f} | workload -{summary['workload_reduction']:.0%} |",
        "", "## LLM cost (estimated at list prices, small=$1/$5, large=$3/$15 per 1M tokens)", "",
        "| | Every alert -> large model | Tiered (SentinelGraph) |", "|---|---|---|",
        f"| Tokens | {summary['bruteforce_tokens']['mean']:,.0f} | {summary['tokens']['mean']:,.0f} |",
        f"| Cost per 2-day window | ${summary['bruteforce_cost_usd']['mean']:.3f} | ${summary['cost_usd']['mean']:.3f} |",
        f"| Saving | - | {summary['cost_saving']:.0%} |",
        "", "## Throughput (lite profile, single Python process, this machine)", "",
        "| Stage | Events/sec |", "|---|---|",
        f"| Sign + publish (shipper) | {tp['ship_sign_per_sec']:,.0f} |",
        f"| Verify + parse + mask + dedupe + firewall + Sigma + store + graph | {tp['processor_events_per_sec']:,.0f} |",
        f"| Full detect() incl. UEBA scoring | {tp['detect_events_per_sec']:,.0f} |",
        f"\n({tp['records']:,} records over 20 simulated days)", "",
        "## Per-seed", "",
        "| Seed | Alerts | Incidents | Escalated | FP escalated | Tiers 0/1/2/3 | Attacks caught |", "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        bt = r["by_tier"]
        caught = ",".join(k.split("_")[0] for k, v in r["attacks_caught"].items() if v)
        lines.append(f"| {r['seed']} | {r['alerts_total']} | {r['incidents']} | {r['escalated_incidents']} | {r['escalated_fp']} | "
                     f"{bt[0]}/{bt[1]}/{bt[2]}/{bt[3]} | {caught} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=5)
    args = ap.parse_args()
    rows = [evaluate_seed(s) for s in range(1, args.seeds + 1)]
    summary = summarize(rows)
    tp = throughput()
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    (out / "eval.json").write_text(json.dumps({"summary": summary, "seeds": rows, "throughput": tp}, indent=1, default=str))
    md = to_markdown(summary, rows, tp)
    (out / "EVAL.md").write_text(md)
    print(md)


if __name__ == "__main__":
    main()
