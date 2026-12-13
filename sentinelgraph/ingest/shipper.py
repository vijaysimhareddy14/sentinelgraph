"""Log shipper (what Fluent Bit/Vector does in the full profile): signs every record with the
sender's key and a per-sender sequence number, then publishes to the raw topic."""
from __future__ import annotations

from collections import defaultdict

from sentinelgraph.common.bus import Bus
from sentinelgraph.security.signing import sign_message


class Shipper:
    def __init__(self, bus: Bus, key: bytes) -> None:
        self.bus = bus
        self.key = key
        self.seq: dict[str, int] = defaultdict(int)

    def ship(self, topic: str, sender: str, payload: dict) -> dict:
        stream = f"{sender}|{topic}"          # one ordered stream per sender per log type
        self.seq[stream] += 1
        msg = sign_message(payload, sender, self.seq[stream], self.key)
        msg["stream"] = topic
        self.bus.publish(topic, msg)
        return msg

    def ship_all(self, records: list[tuple[str, str, dict]]) -> int:
        for topic, sender, payload in sorted(records, key=lambda r: r[2]["_t"]):
            self.ship(topic, sender, payload)
        return len(records)
