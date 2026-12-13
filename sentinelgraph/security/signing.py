"""Message integrity for data in transit, plus a tamper-evident audit log.

* Every log shipper signs each message (HMAC-SHA256 over the canonical payload + sender + seq).
  mTLS proves *which machine* is connected; the signature proves the *message* was not altered
  after it left that machine (e.g. by a compromised broker or a replay).
* Per-sender sequence numbers let the processor detect deleted logs (gaps).
* The audit log is a hash chain: each record stores the hash of the previous one, so editing or
  deleting any past record breaks every hash after it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def sign_message(payload: dict, sender: str, seq: int, key: bytes) -> dict:
    body = {"payload": payload, "sender": sender, "seq": seq, "ts": time.time()}
    body["sig"] = hmac.new(key, _canonical({k: body[k] for k in ("payload", "sender", "seq", "ts")}), hashlib.sha256).hexdigest()
    return body


def verify_message(msg: dict, key: bytes) -> bool:
    try:
        expected = hmac.new(key, _canonical({k: msg[k] for k in ("payload", "sender", "seq", "ts")}), hashlib.sha256).hexdigest()
    except KeyError:
        return False
    return hmac.compare_digest(expected, str(msg.get("sig", "")))


@dataclass
class SequenceTracker:
    """Detects gaps (deleted/dropped logs) and replays (duplicate seq) per sender."""

    last: dict[str, int] = field(default_factory=dict)

    def check(self, sender: str, seq: int) -> str | None:
        prev = self.last.get(sender)
        if prev is not None and seq <= prev:
            return f"replay_or_reorder: seq {seq} <= last {prev}"
        self.last[sender] = seq
        if prev is not None and seq > prev + 1:
            return f"gap: {seq - prev - 1} messages missing after seq {prev}"
        return None


class HashChainAudit:
    """Append-only, tamper-evident log of every decision and action."""

    GENESIS = "0" * 64

    def __init__(self) -> None:
        self.records: list[dict] = []

    def append(self, kind: str, data: dict) -> dict:
        prev = self.records[-1]["hash"] if self.records else self.GENESIS
        rec = {"i": len(self.records), "ts": time.time(), "kind": kind, "data": data, "prev": prev}
        rec["hash"] = hashlib.sha256(_canonical({k: rec[k] for k in ("i", "ts", "kind", "data", "prev")})).hexdigest()
        self.records.append(rec)
        return rec

    def verify(self) -> tuple[bool, int | None]:
        """Returns (ok, index_of_first_bad_record)."""
        prev = self.GENESIS
        for idx, rec in enumerate(self.records):
            h = hashlib.sha256(_canonical({k: rec[k] for k in ("i", "ts", "kind", "data", "prev")})).hexdigest()
            if rec["prev"] != prev or rec["hash"] != h or rec["i"] != idx:
                return False, idx
            prev = rec["hash"]
        return True, None
