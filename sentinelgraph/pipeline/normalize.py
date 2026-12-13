"""Parse four raw log formats into the normalized Event schema, mask PII, and de-duplicate.

Raw formats handled (the same shapes real tools emit):
  raw.endpoint  Windows Security / Sysmon JSON   (EventID 4624, 4625, 1, 3)
  raw.auth      Linux sshd syslog lines
  raw.network   Zeek conn.log JSON
  raw.cloud     AWS CloudTrail JSON
"""
from __future__ import annotations

import hashlib
import hmac
import re
from collections import OrderedDict
from datetime import datetime, timezone

from sentinelgraph.common.schema import Event

# ---------------------------------------------------------------- parsing

_SSH_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<result>Failed|Accepted) \w+ for (invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)


def _ts(value) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    s = str(value).replace("Z", "+00:00")
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _user(u: str | None) -> str | None:
    if not u:
        return None
    u = u.split("\\")[-1].split("@")[0].strip().lower()
    return u or None


def parse_endpoint(r: dict) -> Event:
    eid = int(r.get("EventID", 0))
    base = dict(
        time=_ts(r["UtcTime"]),
        source="sysmon",
        source_host=str(r.get("Computer", "unknown")).lower(),
        raw_message=r.get("Message"),
        labels=r.get("_labels", {}),
    )
    if eid in (4624, 4625):
        return Event(
            **base,
            class_name="authentication",
            activity="logon_success" if eid == 4624 else "logon_failed",
            user=_user(r.get("TargetUserName")),
            src_ip=r.get("IpAddress"),
            dst_host=str(r.get("Computer", "")).lower(),
            status="success" if eid == 4624 else "failure",
            user_agent=r.get("WorkstationName"),
        )
    if eid in (1, 4688):
        return Event(
            **base,
            class_name="process_activity",
            activity="process_start",
            user=_user(r.get("User")),
            process=(r.get("Image") or "").split("\\")[-1].lower() or None,
            parent_process=(r.get("ParentImage") or "").split("\\")[-1].lower() or None,
            command_line=r.get("CommandLine"),
            dst_host=str(r.get("Computer", "")).lower(),
        )
    if eid == 3:
        return Event(
            **base,
            class_name="network_activity",
            activity="connect",
            user=_user(r.get("User")),
            process=(r.get("Image") or "").split("\\")[-1].lower() or None,
            src_ip=r.get("SourceIp"),
            dst_ip=r.get("DestinationIp"),
            dst_host=(r.get("DestinationHostname") or "").lower() or None,
            dst_port=int(r["DestinationPort"]) if r.get("DestinationPort") else None,
        )
    raise ValueError(f"unsupported EventID {eid}")


def parse_auth(r: dict) -> Event:
    line = r["line"]
    m = _SSH_RE.match(line)
    if not m:
        raise ValueError("unparseable sshd line")
    ok = m["result"] == "Accepted"
    return Event(
        time=_ts(m["ts"]),
        source="auth",
        source_host=m["host"].lower(),
        class_name="authentication",
        activity="logon_success" if ok else "logon_failed",
        user=_user(m["user"]),
        src_ip=m["ip"],
        dst_host=m["host"].lower(),
        dst_port=22,
        status="success" if ok else "failure",
        raw_message=line,
        labels=r.get("_labels", {}),
    )


def parse_network(r: dict) -> Event:
    return Event(
        time=_ts(r["ts"]),
        source="zeek",
        source_host=str(r.get("sensor", "zeek")).lower(),
        class_name="network_activity",
        activity="connect",
        src_ip=r.get("id.orig_h"),
        dst_ip=r.get("id.resp_h"),
        dst_host=(r.get("resp_host") or None),
        dst_port=r.get("id.resp_p"),
        bytes_out=int(r.get("orig_bytes") or 0),
        status=r.get("conn_state"),
        user_agent=r.get("user_agent"),
        labels=r.get("_labels", {}),
    )


def parse_cloud(r: dict) -> Event:
    ident = r.get("userIdentity", {})
    params = r.get("requestParameters") or {}
    return Event(
        time=_ts(r["eventTime"]),
        source="cloudtrail",
        source_host=str(r.get("recipientAccountId", "aws")),
        class_name="api_activity",
        activity="api_call",
        user=_user(ident.get("userName") or ident.get("arn", "").split("/")[-1]),
        src_ip=r.get("sourceIPAddress"),
        api=r.get("eventName"),
        dst_host=r.get("eventSource"),
        status="failure" if r.get("errorCode") else "success",
        user_agent=r.get("userAgent"),
        command_line=" ".join(f"{k}={v}" for k, v in sorted(params.items())) or None,
        labels=r.get("_labels", {}),
    )


PARSERS = {
    "raw.endpoint": parse_endpoint,
    "raw.auth": parse_auth,
    "raw.network": parse_network,
    "raw.cloud": parse_cloud,
}

# ---------------------------------------------------------------- PII masking

_PII = [
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
    ("AADHAAR", re.compile(r"\b\d{4}\s\d{4}\s\d{4}\b")),
    ("PHONE", re.compile(r"(?<!\d)(?:\+91[- ]?)?[6-9]\d{9}(?!\d)")),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("AWSKEY", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("PASSWORD", re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*\S+")),
]


class PIIMasker:
    """Replaces PII with deterministic keyed tokens (same value -> same token), so analysts can
    still correlate 'the same email appears in 3 alerts' without ever seeing the value."""

    def __init__(self, key: bytes) -> None:
        self.key = key
        self.masked = 0

    def _token(self, kind: str, value: str) -> str:
        return f"<{kind}:{hmac.new(self.key, value.encode(), hashlib.sha256).hexdigest()[:8]}>"

    def mask_text(self, text: str | None) -> str | None:
        if not text:
            return text
        for kind, rx in _PII:
            def repl(m, kind=kind):
                self.masked += 1
                return self._token(kind, m.group(0))
            text = rx.sub(repl, text)
        return text

    def mask(self, e: Event) -> Event:
        for f in ("raw_message", "command_line", "user_agent"):
            setattr(e, f, self.mask_text(getattr(e, f)))
        return e


# ---------------------------------------------------------------- de-duplication

class Deduper:
    """Drops exact repeats inside a short window (LRU). Duplicate shippers and retry storms are the
    most common source of overload, and they carry no new information."""

    def __init__(self, window_s: int = 2, capacity: int = 200_000) -> None:
        self.window = window_s
        self.cap = capacity
        self.seen: OrderedDict[str, float] = OrderedDict()
        self.dropped = 0

    def is_dup(self, e: Event) -> bool:
        key = "|".join(
            str(x) for x in (e.source, e.source_host, e.activity, e.user, e.src_ip, e.dst_ip, e.dst_port, e.command_line, e.api, e.bytes_out)
        )
        t = e.time.timestamp()
        prev = self.seen.get(key)
        if prev is not None and t - prev <= self.window:
            self.dropped += 1
            return True
        self.seen[key] = t
        self.seen.move_to_end(key)
        if len(self.seen) > self.cap:
            self.seen.popitem(last=False)
        return False
