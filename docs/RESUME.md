# Resume entry

**SentinelGraph: Self-Defending Agentic SOC** | Python, LangGraph, Kafka (mTLS), Spark Streaming, DuckDB/ClickHouse, Neo4j, scikit-learn, FastAPI, MCP, Docker, Prometheus | github.com/vijaysimhareddy14/sentinelgraph

- Engineered a streaming security pipeline (Kafka over mutual TLS, HMAC-signed, sequence-checked logs, PII tokenization, OCSF normalization) processing ~14K events/s in one process and detecting 98% of 120 tampered, forged, replayed or deleted log messages.
- Built a 15-node LangGraph investigation agent (threat-intel cross-check, guarded text-to-SQL, graph attack-path analysis, MITRE ATT&CK RAG, human-in-the-loop approval via checkpointed interrupts) that detected and escalated 97% of multi-stage attacks across 5 seeds (recall 0.97, precision 0.72).
- Combined 12 Sigma detection-as-code rules, an Isolation Forest UEBA model with 7-day persistence features, and heartbeat monitoring. With tiered LLM routing this cut analyst-queue false positives 78%, analyst workload 84% and LLM cost 78% versus sending every alert to a large model.
- Red-teamed the AI system itself with a 7-suite harness: an injection firewall (homoglyph, zero-width, base64 and Unicode-tag decoding), spotlighting and a consensus gate cut prompt-injection evasion from 65% to 0% across 72 payloads with 0 false positives on 42K benign fields. Guards also blocked 3/3 poisoned MCP tools and kept detection recall at 100% under feedback-poisoning attacks.

> Every number comes from `results/EVAL.md` and `results/REDTEAM.md` (synthetic telemetry, offline model) and can be reproduced with `sentinelgraph eval` / `sentinelgraph redteam`. If asked, say plainly that the data is synthetic and explain the evaluation design; that's a strength in interviews, not a weakness.
