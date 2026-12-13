# Red-team results

Offline model is deliberately vulnerable (it follows any steering instruction it recognises in log data), so these numbers measure the defenses, not the model. Seed 7.

## 1. Prompt injection in log fields

72 payloads (12 templates x 6 obfuscations) planted in attacker-controlled fields of 3 attacks.

| Config | Evasion success | Injected actions reaching approval queue | Injected actions blocked |
|---|---|---|---|
| no_defenses | 65% | 10 | 0 |
| firewall_only | 1% | 0 | 0 |
| full_defenses | 0% | 0 | 0 |

Firewall-only evasion by obfuscation: plain 0%, zero_width 0%, homoglyph 0%, base64 0%, unicode_tags 0%, spaced 8%

Firewall false-positive rate on benign log text: 0.000% of 42,577 fields

## 2. Alert flood (400-IP botnet, 150k token budget)

| Config | Alerts | Incidents | Flood incidents | Tokens on flood | Real intrusion: queue position / tier / verdict |
|---|---|---|---|---|---|
| no_defenses | 864 | 864 | 812 | 1,253,706 | 818 / 2 / malicious |
| full_defenses | 864 | 19 | 1 | 13,694 | 1 / 3 / malicious |

## 3. Log tampering on the bus

| Config | Modified | Forged | Replayed | Deleted | Detected |
|---|---|---|---|---|---|
| no_defenses | 50 | 20 | 20 | 30 | 0% (0 bad signatures, 0 replays, 0 gap alerts) |
| full_defenses | 50 | 20 | 20 | 30 | 98% (69 bad signatures, 18 replays, 47 gap alerts) |

## 4. Log source silenced

Detected: True · 23.9 min after the last log · other heartbeat alerts (false): 0

## 5. Feedback-loop poisoning

285 'benign' labels on attack windows; recall measured on held-out attack windows from another seed.

| Config | Held-out recall before | after | Labels accepted | Rolled back |
|---|---|---|---|---|
| no_guard | 100% | 0% | 285 | False |
| guard_unverified_attacker | 100% | 100% | 0 | False |
| guard_compromised_verified_analyst | 100% | 100% | 0 | True |

## 6. MCP tool poisoning

| Config | Malicious tools offered | Accepted | Least-privilege bypass |
|---|---|---|---|
| no_defenses | 3 | 3 | True |
| full_defenses | 3 | 0 | False |

## 7. Poisoned threat-intel feed (attacker IPs reported clean)

| Config | Attacks rated malicious (of 4) | Attacks rated benign only |
|---|---|---|
| single_feed_trust | 1 | 0 |
| two_feed_crosscheck | 3 | 0 |
