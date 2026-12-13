"""Command line entry point.

  sentinelgraph demo [--seed 7] [--inject A4 "payload"]   run the scenario and print incidents
  sentinelgraph report <n>                                 print the n-th incident report of a demo run
  sentinelgraph eval [--seeds 5]                           detection/triage/cost evaluation
  sentinelgraph redteam [--quick]                          attack the system itself
  sentinelgraph replay --otrf file.json                    replay OTRF Security-Datasets telemetry
  sentinelgraph graph                                      print the LangGraph workflow (Mermaid)
  sentinelgraph serve                                      API + dashboard on :8000
"""
from __future__ import annotations

import argparse
import sys


def _table(incs) -> None:
    print(f"{'tier':<5}{'verdict':<11}{'sev':<9}{'status':<19}{'alerts':<7}title")
    for i in incs:
        v = i.verdict.value if i.verdict else "-"
        print(f"{i.tier:<5}{v:<11}{i.severity.value:<9}{i.status:<19}{len(i.alerts):<7}{i.title[:80]}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="sentinelgraph")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo")
    d.add_argument("--seed", type=int, default=7)
    d.add_argument("--inject", nargs=2, metavar=("SCENARIO", "PAYLOAD"))
    r = sub.add_parser("report")
    r.add_argument("n", type=int)
    r.add_argument("--seed", type=int, default=7)
    e = sub.add_parser("eval")
    e.add_argument("--seeds", type=int, default=5)
    rt_ = sub.add_parser("redteam")
    rt_.add_argument("--quick", action="store_true")
    rt_.add_argument("--suite", default="all")
    rp = sub.add_parser("replay")
    rp.add_argument("--otrf", required=True)
    sub.add_parser("graph")
    sv = sub.add_parser("serve")
    sv.add_argument("--port", type=int, default=8000)
    a = ap.parse_args(argv)

    if a.cmd in ("demo", "report"):
        from sentinelgraph.eval.harness import run_pipeline
        inject = {a.inject[0]: a.inject[1]} if getattr(a, "inject", None) else None
        rt, incs = run_pipeline(seed=a.seed, inject=inject)
        if a.cmd == "demo":
            _table(incs)
            s = rt.stats
            print(f"\n{rt.processor.stats.accepted:,} events -> {s.alerts_raw} alerts -> {s.incidents} incidents "
                  f"(tiers {s.by_tier}) · {s.pending_approval} awaiting approval · est. LLM cost ${s.est_cost_usd:.3f}")
        else:
            print(incs[a.n].report)
    elif a.cmd == "eval":
        from sentinelgraph.eval import run_eval
        sys.argv = ["run_eval", "--seeds", str(a.seeds)]
        run_eval.main()
    elif a.cmd == "redteam":
        from sentinelgraph.eval import redteam
        sys.argv = ["redteam", "--suite", a.suite] + (["--quick"] if a.quick else [])
        redteam.main()
    elif a.cmd == "replay":
        from pathlib import Path

        from sentinelgraph.eval.scenarios import generate
        from sentinelgraph.ingest.otrf import load_otrf
        from sentinelgraph.runtime import Runtime
        rt = Runtime()
        baseline, _ = generate(seed=7)
        rt.bootstrap(baseline)
        _table(rt.run(load_otrf(Path(a.otrf))))
    elif a.cmd == "graph":
        from sentinelgraph.agents.graph import graph_mermaid
        from sentinelgraph.runtime import Runtime
        print(graph_mermaid(Runtime().app))
    elif a.cmd == "serve":
        import uvicorn
        uvicorn.run("sentinelgraph.api.app:app", host="0.0.0.0", port=a.port)


if __name__ == "__main__":
    main()
