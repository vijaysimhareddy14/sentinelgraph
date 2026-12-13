"""Silence detection. An attacker who disables the log agent on a compromised host makes that host
go quiet. Each sender's normal cadence is learned (EWMA of inter-arrival gaps); a sender that stays
silent far longer than usual raises its own alert."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from sentinelgraph.common.schema import Alert, Severity


@dataclass
class Heartbeat:
    min_timeout_s: int = 900
    factor: float = 4.0
    min_samples: int = 20
    last: dict[str, datetime] = field(default_factory=dict)
    gap: dict[str, float] = field(default_factory=dict)
    n: dict[str, int] = field(default_factory=dict)
    alerted: set = field(default_factory=set)
    monitored: set | None = None   # always-on assets from the inventory; laptops legitimately sleep

    def observe(self, sender: str, t: datetime) -> None:
        if self.monitored is not None and sender not in self.monitored:
            return
        prev = self.last.get(sender)
        if prev is not None and t > prev:
            g = (t - prev).total_seconds()
            self.gap[sender] = 0.9 * self.gap.get(sender, g) + 0.1 * g
            self.n[sender] = self.n.get(sender, 0) + 1
        if prev is None or t > prev:
            self.last[sender] = t
        self.alerted.discard(sender)

    def check(self, now: datetime) -> list[Alert]:
        out = []
        for sender, t in self.last.items():
            if self.n.get(sender, 0) < self.min_samples or sender in self.alerted:
                continue
            silent = (now - t).total_seconds()
            limit = max(self.min_timeout_s, self.factor * self.gap.get(sender, 0))
            if silent > limit:
                self.alerted.add(sender)
                out.append(Alert(
                    time=now, detector="heartbeat", rule_id="sg-hb-001",
                    title=f"Log source went silent: {sender} ({int(silent // 60)} min, normal gap {int(self.gap[sender])}s)",
                    severity=Severity.high, mitre=["T1562.001"], entities={"host": sender},
                ))
        return out
