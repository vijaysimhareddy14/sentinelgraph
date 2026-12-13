"""Message bus abstraction.

* MemoryBus  - bounded in-process topics; used by the lite profile, tests and the eval harness.
* KafkaBus   - Kafka/Redpanda over mutual TLS (full profile).

Both expose the same tiny API so every stage is transport-agnostic. Kafka is what absorbs spikes:
producers never block on slow consumers, the backlog sits on disk (retention), and consumer lag is
the autoscaling signal (see infra/k8s/keda-scaledobject.yaml).
"""
from __future__ import annotations

import json
from collections import defaultdict, deque
from typing import Iterator, Protocol

TOPICS = {
    "raw": ["raw.endpoint", "raw.network", "raw.auth", "raw.cloud"],
    "normalized": "events.normalized",
    "alerts": "alerts",
    "incidents": "incidents",
    "deadletter": "deadletter",
}


class Bus(Protocol):
    def publish(self, topic: str, msg: dict) -> None: ...
    def consume(self, topic: str, max_messages: int = 500) -> list[dict]: ...
    def lag(self, topic: str) -> int: ...


class MemoryBus:
    """Bounded topics. When a topic is full the oldest message is dropped and counted (overflow)."""

    def __init__(self, max_per_topic: int = 2_000_000) -> None:
        self.topics: dict[str, deque] = defaultdict(lambda: deque(maxlen=max_per_topic))
        self.max = max_per_topic
        self.dropped: dict[str, int] = defaultdict(int)
        self.published: dict[str, int] = defaultdict(int)

    def publish(self, topic: str, msg: dict) -> None:
        q = self.topics[topic]
        if len(q) == self.max:
            self.dropped[topic] += 1
        q.append(msg)
        self.published[topic] += 1

    def consume(self, topic: str, max_messages: int = 500) -> list[dict]:
        q = self.topics[topic]
        n = min(max_messages, len(q))
        return [q.popleft() for _ in range(n)]

    def drain(self, topic: str, batch: int = 5000) -> Iterator[list[dict]]:
        while self.topics[topic]:
            yield self.consume(topic, batch)

    def lag(self, topic: str) -> int:
        return len(self.topics[topic])


class KafkaBus:  # pragma: no cover - needs a running broker
    """Kafka over mTLS. Requires `pip install confluent-kafka` and certs from scripts/gen_certs.sh."""

    def __init__(self, bootstrap: str, ca: str, cert: str, key: str, group: str = "sentinelgraph") -> None:
        from confluent_kafka import Consumer, Producer

        tls = {
            "bootstrap.servers": bootstrap,
            "security.protocol": "SSL",
            "ssl.ca.location": ca,
            "ssl.certificate.location": cert,
            "ssl.key.location": key,
            "ssl.endpoint.identification.algorithm": "https",
        }
        self.producer = Producer({**tls, "linger.ms": 20, "compression.type": "zstd", "enable.idempotence": True, "acks": "all"})
        self._consumers: dict[str, Consumer] = {}
        self._tls, self._group = tls, group
        self._Consumer = Consumer

    def publish(self, topic: str, msg: dict) -> None:
        self.producer.produce(topic, json.dumps(msg, default=str).encode())
        self.producer.poll(0)

    def _consumer(self, topic: str):
        if topic not in self._consumers:
            c = self._Consumer({**self._tls, "group.id": f"{self._group}.{topic}", "auto.offset.reset": "earliest", "enable.auto.commit": False})
            c.subscribe([topic])
            self._consumers[topic] = c
        return self._consumers[topic]

    def consume(self, topic: str, max_messages: int = 500) -> list[dict]:
        c = self._consumer(topic)
        msgs = c.consume(num_messages=max_messages, timeout=1.0)
        out = [json.loads(m.value()) for m in msgs if m.error() is None]
        if msgs:
            c.commit(asynchronous=False)  # at-least-once: commit only after the batch is handled
        return out

    def lag(self, topic: str) -> int:
        c = self._consumer(topic)
        total = 0
        for tp in c.assignment():
            lo, hi = c.get_watermark_offsets(tp, timeout=2)
            pos = c.position([tp])[0].offset
            total += hi - (pos if pos >= 0 else lo)
        return total


def make_bus(settings) -> Bus:
    if settings.profile == "full":
        return KafkaBus(settings.kafka_bootstrap, settings.kafka_ca, settings.kafka_cert, settings.kafka_key)
    return MemoryBus()
