# SentinelGraph: a self-defending agentic SOC

SentinelGraph streams security logs through an encrypted pipeline and detects attacks with Sigma rules plus a behavioural ML model. A team of **LangGraph** agents then investigates each incident like a tier-2 analyst would: threat intel, text-to-SQL, graph analysis and MITRE ATT&CK mapping. Containment actions run only after a human approves them.

The agents read attacker-controlled data, so the system also **defends itself** against prompt injection, alert floods, log tampering, feedback poisoning, poisoned MCP tools and poisoned threat-intel feeds. A red-team suite measures each of those defenses.

```
logs ─► sign ─► Kafka (mTLS) ─► verify ─► normalize ─► mask PII ─► dedupe ─► injection firewall
                                                                                  │
            ┌──────────── Sigma rules + UEBA (Isolation Forest) + heartbeat ◄─────┘
            ▼
   rate-limit ─► fold ─► group into incidents (entities + graph links) ─► priority queue ─► tier router
                                                                                              │
   tier 0 allowlist · tier 1 rules/ML · tier 2 small LLM · tier 3 large LLM + full LangGraph investigation
                                                                                              │
   prepare ─► enrich ─► investigate (SQL + graph) ─► MITRE RAG ─► triage ─► critic ─► plan ─► ⏸ human ─► act ─► report
```

## Results (synthetic 40-person company, 5 seeds, offline model)

| What | Result |
|---|---|
| Attack scenarios caught and escalated (6 scenarios × 5 seeds) | **97%** (29/30; slow exfil missed on 1 seed) |
| Incident precision / recall / F1 | **0.72 / 0.97 / 0.82** |
| False positives in analyst queue vs rules-only SOC | 9.0 → 2.0 (**−78%**) |
| Analyst workload (alerts → escalated incidents) | 45.2 → 7.2 (**−84%**) |
| LLM cost vs sending every alert to the large model | $0.52 → $0.11 per 2 days (**−78%**) |
| Stream throughput, one Python process (lite profile) | **~14,000 events/s** |
| Prompt-injection evasion (72 payloads, 6 obfuscations) | 65% undefended → **0%** |
| Real intrusion's queue position during a 400-IP alert flood | #818 undefended → **#1** |
| Tampered, forged, replayed or deleted log messages detected | 0% → **98%** |
| Detection recall after a feedback-poisoning attack | 0% unguarded → **100%** |
| Malicious MCP tools accepted | 3/3 → **0/3** |

Full tables: [`results/EVAL.md`](results/EVAL.md) and [`results/REDTEAM.md`](results/REDTEAM.md). Reproduce them with `sentinelgraph eval` and `sentinelgraph redteam`.

> **How to read these numbers:** they come from synthetic telemetry and a deterministic offline "LLM", so they're repeatable and cost nothing. For the red-team suite, the offline model is deliberately vulnerable: it follows any steering instruction it can read. The injection numbers therefore measure the **defenses**, not a model's own judgment. Run with a real model to measure the model too (see below).

## Quick start (lite profile: no Docker, runs in 8 GB RAM)

```bash
pip install -e ".[dev]"
sentinelgraph demo                     # 9 days of telemetry -> incidents table
sentinelgraph report 0                 # full incident report with reconstructed attack timeline
sentinelgraph serve                    # dashboard + API at http://localhost:8000 (click "Load demo")
sentinelgraph eval --seeds 5           # results/EVAL.md
sentinelgraph redteam                  # results/REDTEAM.md (~4 min)
pytest -q                              # 23 tests
```

![dashboard](docs/dashboard.png)

*Dashboard: incident queue, containment actions waiting for approval, live report.*

Use a real model:

```bash
export SG_LLM_PROVIDER=anthropic ANTHROPIC_API_KEY=...     # or openai / ollama
export SG_LLM_SMALL_MODEL=claude-haiku-5-5 SG_LLM_LARGE_MODEL=claude-sonnet-5-5
sentinelgraph redteam --suite injection
```

Full profile (Kafka mTLS, ClickHouse, Neo4j, pgvector, Prometheus, Grafana; about 12–16 GB):

```bash
./scripts/gen_certs.sh && docker compose up -d
```

## What happens to one attack

Scenario A1 from the demo, reconstructed automatically by the agents (`sentinelgraph report 0`):

```
01:10 fin-srv01  administrator  logon_failed x38   185.220.101.47 -> fin-srv01     brute force from a Tor exit
01:14 fin-srv01  rahul          logon_success      185.220.101.47 -> fin-srv01     account compromised
01:19 fin-srv01  rahul          process_start      whoami /priv, net user /domain, nltest /dclist ...
01:29 fin-srv01  rahul          process_start      procdump64.exe -ma lsass.exe    credential dump
01:39 fin-srv01  rahul          process_start      PsExec.exe \\prod-db01          lateral movement
01:44 prod-db01  rahul          process_start      sqlcmd BACKUP DATABASE crm
01:59 prod-db01  -              connect            10.0.2.30 -> 193.42.33.14       220 MB exfiltration
+24 min          heartbeat: fin-srv01 log agent silent                             defense evasion
```

These 11 alerts from 3 detectors (Sigma, UEBA, heartbeat), joined through shared entities and new graph links, become **one** incident. It's routed to tier 3, rated malicious (critical), and mapped to 10 ATT&CK techniques. Five containment actions are proposed and the run pauses for an analyst. `prod-db01` and `dc01` are on the protected-asset list, so the AI can never act on them, even if log content asks it to.

## Architecture

### 1. Data pipeline: data in transit

| Step | Implementation | Why |
|---|---|---|
| Ship | `ingest/shipper.py` signs each record with HMAC-SHA256, using a sequence number per sender and stream | mTLS proves *who* connected; the signature proves the *message* wasn't changed after it left |
| Transport | Kafka with `ssl.client.auth=required` (mTLS), 7-day retention, zstd, idempotent producer | the backlog absorbs spikes and outages; consumer lag drives autoscaling |
| Verify | `pipeline/processor.py`: bad signature → dead-letter; sequence gaps → "deleted logs" alert; repeats → replay alert | tampering becomes a detection instead of a blind spot |
| Normalize | 4 real formats (Windows Security/Sysmon, sshd syslog, Zeek conn, CloudTrail) → OCSF-style schema | one schema for every detector and agent |
| Privacy | keyed tokenization of emails, phone numbers, Aadhaar, PAN, cards, AWS keys, passwords | analysts can still correlate "same email in 3 alerts" without ever seeing the value |
| Scale | Spark Structured Streaming job (`pipeline/spark_job.py`), KEDA scaling on Kafka lag (`infra/k8s/`) | 1→12 stream workers on spikes; agent workers scale to 0 at night |

### 2. Detection: three methods that don't share blind spots

* **Sigma rules** (`rules/*.yml`, `detect/sigma.py`). Detection-as-code with a custom engine covering field modifiers, boolean conditions and Sigma-v2 `event_count`/`value_count` correlations. 12 rules across credential access, execution, lateral movement, persistence, discovery, cloud and exfiltration.
* **UEBA** (`detect/anomaly.py`). An Isolation Forest over 15 per-entity hourly features, trained progressively so that "new host / new destination" features have realistic baselines. 7-day features catch **slow-and-low exfiltration** that never crosses any single-window threshold. Each alert carries a z-score explanation.
* **Heartbeat** (`detect/heartbeat.py`). Learns each always-on sender's cadence and raises an alert when one goes silent, which catches attackers who kill the log agent.

### 3. Load and cost control (`triage/tiering.py`)

Per-source token-bucket rate limiting, with suppressed alerts reported as a "flood" alert. Then duplicate folding, then incident grouping. Grouping uses union-find over shared entities plus **new graph relationships**, which is how the lateral move to `prod-db01` joins the `fin-srv01` intrusion. Next come a severity priority queue, a semantic cache (never used for high severity) and a daily token budget that degrades tier 3 to tier 2 when it's nearly spent.

### 4. Investigation agents (`agents/graph.py`, LangGraph)

| Node | Does |
|---|---|
| `router` | tier decision, semantic-cache lookup |
| `prepare` | runs every event through the injection firewall and computes deterministic signals; extracts IOCs, including from base64/UTF-16 PowerShell |
| `enrich` | two-feed threat-intel cross-check; graph: new relationships, blast radius, crown jewels; identity context from the IdP |
| `investigate` | text-to-SQL over the event store (through `SQLGuard`) + follows attack paths through new graph edges |
| `mitre` | RAG over an ATT&CK knowledge base; may only choose retrieved candidates |
| `triage` | LLM verdict with strict JSON schema (small model at tier 2, large at tier 3) |
| `critic` | consensus gate; loops back to `investigate` when confidence is low |
| `plan` | containment proposal; `OutputValidator` blocks protected assets and targets that aren't in the evidence |
| `brief` → `approval` | draft report, then `interrupt()`: the run is checkpointed and waits for a verified analyst through the API |
| `act` → `report` | simulated SOAR actions written to a **hash-chained audit log**; final report |

Tools are exposed through a least-privilege `ToolRegistry` and over **MCP** (`tools/mcp_server.py`), so Claude Desktop or other agents can query the SOC read-only.

### 5. Self-defense (`security/firewall.py`)

| Attack on SentinelGraph | Defense | Measured |
|---|---|---|
| Prompt injection hidden in user-agent, hostname, command line or log message (plain, zero-width, Cyrillic homoglyphs, base64, invisible Unicode tag characters, spaced letters) | normalizing firewall that quarantines the field and **raises its own alert**; spotlighting with a random boundary and datamarking; consensus gate (an LLM alone can never close a high-severity incident) | 65% → 0% evasion; 0.000% false positives on 42,577 benign fields |
| Injected actions ("disable user ceo", "block 10.0.2.2") | protected-asset list, targets must appear in the evidence, human approval | 10 injected actions reached approval → 0 |
| Alert flood / DDoS of the SOC | rate limiting, folding, grouping, priority queue, token budget | real intrusion #818 → #1 in the queue; 1.25M → 14k tokens spent on the flood |
| Edited, forged, replayed or deleted logs | HMAC signatures, sequence numbers, mTLS | 0% → 98% detected (120 attempts) |
| Killing the log agent | heartbeat | detected 24 min after the last log, 0 false heartbeat alerts |
| Feedback-loop poisoning ("mark this as normal") | verified analysts only, no relabelling of confirmed incidents, a 5% cap on feedback, canary rollback | held-out recall 0% → 100% |
| Malicious or rug-pulled MCP tools | manifest hashes pinned in a signed lockfile, description scanning, per-node ACL | 3/3 → 0/3 accepted |
| Poisoned threat-intel feed | two-feed cross-check (one feed alone can't clear an IP) | attacks rated malicious 1/4 → 3/4 |
| SQL abuse by the text-to-SQL agent | SELECT-only allowlist, view without labels, row limit, DuckDB external access off, read-only ClickHouse user | unit-tested |

## Project layout

```
sentinelgraph/
  ingest/      shipper (signing), OTRF Security-Datasets loader
  pipeline/    normalizers, PII masking, dedupe, stream processor, Spark job
  detect/      Sigma engine, UEBA + feedback guard, heartbeat
  store/       DuckDB/ClickHouse events + SQLGuard, entity graph (networkx/Neo4j), vectors (numpy/pgvector)
  security/    signing + hash-chain audit, injection firewall, spotlighting, output validator, tool registry
  triage/      rate limiter, folder, grouper, priority queue, tier router, semantic cache, token budget
  agents/      LangGraph workflow + prompts
  llm/         Anthropic / OpenAI / Ollama / offline providers
  tools/       threat-intel cross-check, MCP server
  api/         FastAPI + dashboard/      eval/  scenarios, evaluation, red-team suite
rules/  data/  infra/  tests/  results/
```

## Limitations (honest)

* Telemetry is **synthetic** (realistic formats and attack chains, but generated). `sentinelgraph replay --otrf` ingests real recorded attacks from OTRF Security-Datasets.
* Headline numbers use the deterministic offline model. With a real LLM, triage quality and cost will differ; the harness measures both.
* Only the lite profile is exercised in CI. The full-profile adapters (Kafka mTLS, Spark, ClickHouse, Neo4j, pgvector) and the compose file are provided but weren't integration-tested here.
* Two benign scenarios (an 80 MB Dropbox upload, IT creating an access key) are *by policy* always escalated, because they hit high-severity rules and the AI may not close those alone. That policy accounts for the 2.0 false positives per run.
* UEBA produces some benign anomaly incidents, which tier 2 usually closes; slow exfiltration was missed on 1 of 5 seeds.

MIT licensed.
