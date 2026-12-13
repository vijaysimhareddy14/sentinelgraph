"""OCSF-inspired normalized schema shared by every stage of the pipeline."""
from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class Event(BaseModel):
    """One normalized security event (subset of OCSF classes)."""

    event_id: str = Field(default_factory=lambda: new_id("evt"))
    time: datetime
    source: str                       # sysmon | zeek | auth | cloudtrail
    source_host: str                  # who sent the log
    class_name: str                   # authentication | network_activity | process_activity | api_activity
    activity: str                     # logon_failed | logon_success | connect | process_start | api_call
    user: str | None = None
    src_ip: str | None = None
    src_host: str | None = None       # resolved from the asset inventory (CMDB/DHCP)
    dst_ip: str | None = None
    dst_host: str | None = None
    dst_port: int | None = None
    process: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    api: str | None = None
    bytes_out: int | None = None
    status: str | None = None
    user_agent: str | None = None
    raw_message: str | None = None    # free text: attacker-controllable, never trusted
    seq: int | None = None            # per-sender sequence number (gap = deleted logs)
    labels: dict[str, Any] = Field(default_factory=dict)  # ground truth for evaluation only

    def entity_keys(self) -> dict[str, str]:
        out = {}
        if self.user:
            out["user"] = self.user
        host = self.dst_host if self.class_name != "network_activity" else None
        out["host"] = host or self.src_host or self.source_host
        if self.src_ip:
            out["ip"] = self.src_ip
        return out

    def untrusted_fields(self) -> dict[str, str]:
        """Fields an attacker can write arbitrary text into."""
        fields = {
            "raw_message": self.raw_message,
            "command_line": self.command_line,
            "user_agent": self.user_agent,
            "user": self.user,
            "process": self.process,
        }
        return {k: v for k, v in fields.items() if v}


class Alert(BaseModel):
    alert_id: str = Field(default_factory=lambda: new_id("alr"))
    time: datetime
    detector: str                     # sigma | anomaly | heartbeat | firewall | integrity
    rule_id: str
    title: str
    severity: Severity
    mitre: list[str] = Field(default_factory=list)
    entities: dict[str, str] = Field(default_factory=dict)
    score: float = 1.0
    event_ids: list[str] = Field(default_factory=list)
    evidence: list[Event] = Field(default_factory=list)
    count: int = 1                    # how many duplicates were folded into this alert
    details: dict[str, Any] = Field(default_factory=dict)   # detector-specific facts (e.g. UEBA features)

    def signature(self) -> str:
        ent = ",".join(f"{k}={v}" for k, v in sorted(self.entities.items()))
        return f"{self.rule_id}|{ent}"

    def ground_truth(self) -> bool | None:
        labels = [e.labels.get("malicious") for e in self.evidence if "malicious" in e.labels]
        if not labels:
            return None
        return any(bool(x) for x in labels)


class Verdict(str, Enum):
    malicious = "malicious"
    suspicious = "suspicious"
    benign = "benign"


class Action(BaseModel):
    kind: str                         # block_ip | disable_user | isolate_host | reset_credentials
    target: str
    reason: str = ""
    status: str = "proposed"          # proposed | approved | rejected | executed | blocked_protected


class Incident(BaseModel):
    incident_id: str = Field(default_factory=lambda: new_id("inc"))
    created: datetime
    alerts: list[Alert] = Field(default_factory=list)
    entities: dict[str, list[str]] = Field(default_factory=dict)
    severity: Severity = Severity.low
    tier: int = 0
    status: str = "open"              # open | auto_closed | awaiting_approval | resolved
    verdict: Verdict | None = None
    confidence: float = 0.0
    mitre: list[str] = Field(default_factory=list)
    summary: str = ""
    actions: list[Action] = Field(default_factory=list)
    report: str = ""
    timeline: list[str] = Field(default_factory=list)
    trace: list[dict[str, Any]] = Field(default_factory=list)
    tokens: int = 0

    @property
    def title(self) -> str:
        """Headline = most severe alert, rule-based detections preferred over anomalies."""
        if not self.alerts:
            return ""
        best = max(self.alerts, key=lambda a: (a.severity.rank, a.detector in ("sigma", "firewall", "integrity", "heartbeat"), -a.time.timestamp()))
        return best.title

    def all_events(self) -> list[Event]:
        seen, out = set(), []
        for a in self.alerts:
            for e in a.evidence:
                if e.event_id not in seen:
                    seen.add(e.event_id)
                    out.append(e)
        return sorted(out, key=lambda e: e.time)

    def ground_truth(self) -> bool | None:
        gts = [a.ground_truth() for a in self.alerts if a.ground_truth() is not None]
        if not gts:
            return None
        return any(gts)
