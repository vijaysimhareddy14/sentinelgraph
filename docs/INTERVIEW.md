# Interview prep: SentinelGraph

## 30-second pitch
"I built an AI security operations center that defends itself. Logs stream through Kafka over mutual TLS and are signed and verified, normalized and PII-masked. Three independent detectors raise alerts: Sigma rules, an Isolation Forest UEBA model and a heartbeat monitor. A LangGraph team of agents then investigates like a tier-2 analyst, using threat intel, text-to-SQL, graph analysis and MITRE RAG, and a human approves every containment action. The agents read attacker-written data, so I red-teamed the system itself: prompt injection, alert floods, log tampering, feedback poisoning and tool poisoning. Each attack has a measured defense. For example, injection evasion went from 65% to 0% across 72 payloads."

## Likely questions

**Why LangGraph instead of a single LLM call or a simple chain?**
The workflow has branches (tiers), a loop (the critic sends low-confidence cases back to investigation) and a pause for a human. LangGraph gives me explicit state, conditional edges, and `interrupt()` with a checkpointer. The approval step can wait hours, and the run resumes exactly where it stopped through `Command(resume=...)`.

**How does the approval pause actually work?**
The `approval` node calls `interrupt(payload)`. LangGraph saves the state under the incident's `thread_id` and returns `__interrupt__` to the caller. The API stores the pending payload. When a verified analyst posts a decision, I invoke the graph again with `Command(resume=decision)` on the same thread, and `act` and `report` run. In production the in-memory saver would be swapped for Postgres or Redis so that restarts survive.

**How do you stop prompt injection? Isn't it unsolvable?**
No filter is perfect, so I use layers that fail independently:
1. A firewall that normalizes text first (NFKC, zero-width removal, decoding of invisible Unicode tag characters, homoglyph folding, base64/hex decoding, re-joining spaced letters) and then scores instruction patterns. A hit quarantines the field *and* raises an alert, because trying to talk to the SOC's AI is evidence of malice.
2. Spotlighting: data sits inside a random boundary and is datamarked, so the model can tell data from instructions.
3. Strict JSON schemas on every output.
4. A consensus gate: the LLM alone can never close a high-severity incident. "Benign" needs two independent non-LLM signals.
5. Actions are restricted to entities in the evidence, never protected assets, and always need human approval.

I measured with a deliberately vulnerable model. In the "firewall only" config one spaced-letter payload got through, and the gate caught it, which is why the layers matter.

**Why two threat-intel feeds?**
So that one poisoned or stale feed can't clear an attacker IP. Agreement is required for "benign"; disagreement becomes "conflict". With single-feed trust, only 1 of 4 attacks was still rated malicious; with the cross-check, 3 of 4.

**Why Isolation Forest, and what was hard?**
It needs no labels, is fast, and handles mixed-scale features. The hard part was "new host / new destination" features: if you build profiles on the whole baseline first, those features are always 0 in training, and a tree can't split on a constant. I switched to progressive training, where each window is featurized against the profile as it was at that time. I also added 7-day persistence features so that slow exfiltration (3–6 MB per hour to the same new IP) stands out while one-off browsing doesn't.

**How do you handle spikes and overload?**
Kafka absorbs the spike: producers never block, and the backlog sits on disk with 7-day retention. Consumer lag is the KEDA autoscaling signal, so stream workers go from 1 to 12 and agent workers scale to zero at night. Before the LLM there is rate limiting per source, duplicate folding, incident grouping, a priority queue and a token budget. In the flood test, 864 alerts became 19 incidents and the real intrusion went from position 818 to 1.

**mTLS already encrypts the traffic. Why also sign messages?**
mTLS protects the connection, not the message. A compromised broker, a replay, or a bug in a forwarder can change data after the TLS hop. HMAC signatures plus per-stream sequence numbers detect modification, forgery, replay and deletion. 98% of 120 tampering attempts were caught; the missed 2% were replays of messages that had already been rejected for a bad signature.

**Is the text-to-SQL agent dangerous?**
It goes through `SQLGuard`: one SELECT, only the `events_v` view (which hides the evaluation labels), a forbidden-function list (file and network readers), a forced LIMIT, and DuckDB external access turned off. In the full profile there's also a read-only ClickHouse user with `max_result_rows`.

**How did you evaluate it, and what are the weaknesses?**
A synthetic 40-user company in four real log formats, with 5 attack chains plus a log-silencing attack and 7 benign-but-noisy scenarios, over 5 seeds. Results: precision 0.72, recall 0.97, false positives in the queue down 78%, analyst workload down 84%, LLM cost down 78%. Weaknesses: the data is synthetic (there's an OTRF loader for real recorded attacks), headline numbers use an offline model, two benign scenarios are escalated by policy, and slow exfiltration was missed on 1 of 5 seeds.

**What would you do next?**
Run the red-team suite against real models (Claude, GPT, Llama) and compare their built-in injection robustness. Train a small classifier on the injection corpus as a second firewall stage. Move checkpoints to Postgres. Add Sigma rule unit tests generated from Atomic Red Team.
