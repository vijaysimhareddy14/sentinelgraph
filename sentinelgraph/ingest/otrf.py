"""Loader for the OTRF Security-Datasets (a.k.a. Mordor) recorded attack telemetry.

Download any Windows dataset (JSON lines), e.g.
  https://github.com/OTRF/Security-Datasets/tree/master/datasets/atomic/windows
and replay it:  sentinelgraph replay --otrf path/to/file.json

Records are converted into the raw.endpoint format that the normalizer already understands.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

SUPPORTED = {1, 3, 4624, 4625, 4688}


def _epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00").replace(" ", "T")).timestamp()


def load_otrf(path: Path, malicious: bool = True) -> list[tuple[str, str, dict]]:
    out = []
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        eid = int(r.get("EventID", 0))
        if eid not in SUPPORTED:
            continue
        ts = r.get("UtcTime") or r.get("@timestamp") or r.get("TimeCreated")
        host = (r.get("Hostname") or r.get("Computer") or "unknown").split(".")[0].lower()
        payload = {
            "EventID": eid, "UtcTime": ts, "Computer": host,
            "TargetUserName": r.get("TargetUserName"), "IpAddress": r.get("IpAddress"),
            "User": r.get("User") or r.get("SubjectUserName"), "Image": r.get("Image") or r.get("NewProcessName"),
            "ParentImage": r.get("ParentImage") or r.get("ParentProcessName"), "CommandLine": r.get("CommandLine"),
            "SourceIp": r.get("SourceIp"), "DestinationIp": r.get("DestinationIp"),
            "DestinationHostname": r.get("DestinationHostname"), "DestinationPort": r.get("DestinationPort"),
            "Message": r.get("Message"), "_t": _epoch(ts), "_labels": {"scenario": "otrf", "malicious": malicious},
        }
        out.append(("raw.endpoint", host, payload))
    return out
