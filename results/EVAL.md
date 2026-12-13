# Evaluation results

Seeds: [1, 2, 3, 4, 5] · synthetic 40-person company · 7-day baseline + 2-day live window · offline (deterministic) LLM

## Detection & triage

| Metric | Value |
|---|---|
| Attack scenarios detected and escalated (A1-A6) | 97% |
| Incident precision | 0.72 ± 0.03 |
| Incident recall | 0.97 ± 0.07 |
| Incident F1 | 0.82 ± 0.03 |
| Benign-but-noisy scenarios escalated (N1-N7) | 29% |

## Analyst workload

| | Rules-only SOC | SentinelGraph |
|---|---|---|
| Items in analyst queue | 27.0 Sigma alerts | 7.2 incidents |
| False positives in queue | 9.0 | 2.0 |
| FP reduction | - | 78% |
| Alerts (all detectors) -> escalated incidents | 45.2 -> 7.2 | workload -84% |

## LLM cost (estimated at list prices, small=$1/$5, large=$3/$15 per 1M tokens)

| | Every alert -> large model | Tiered (SentinelGraph) |
|---|---|---|
| Tokens | 135,702 | 33,317 |
| Cost per 2-day window | $0.517 | $0.111 |
| Saving | - | 78% |

## Throughput (lite profile, single Python process, this machine)

| Stage | Events/sec |
|---|---|
| Sign + publish (shipper) | 126,487 |
| Verify + parse + mask + dedupe + firewall + Sigma + store + graph | 16,178 |
| Full detect() incl. UEBA scoring | 13,719 |

(36,937 records over 20 simulated days)

## Per-seed

| Seed | Alerts | Incidents | Escalated | FP escalated | Tiers 0/1/2/3 | Attacks caught |
|---|---|---|---|---|---|---|
| 1 | 42 | 13 | 7 | 2 | 2/2/3/6 | A1,A2,A3,A4,A5,A6 |
| 2 | 48 | 18 | 8 | 2 | 2/2/7/7 | A1,A2,A3,A4,A5,A6 |
| 3 | 39 | 14 | 6 | 2 | 2/2/4/6 | A1,A2,A3,A4,A6 |
| 4 | 55 | 22 | 8 | 2 | 2/2/11/7 | A1,A2,A3,A4,A5,A6 |
| 5 | 42 | 15 | 7 | 2 | 2/2/5/6 | A1,A2,A3,A4,A5,A6 |
