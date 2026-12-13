"""Stream processor (lite profile). The Spark Structured Streaming job in pipeline/spark_job.py does
the same parse/normalize/mask steps at scale for the full profile.

Per message:  verify signature -> check sequence (gaps/replays) -> parse -> mask PII -> dedupe
              -> heartbeat -> injection scan (raises firewall alerts) -> store + graph -> Sigma
Bad messages never crash the stream: they go to the dead-letter topic with a reason.
"""
from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field

from sentinelgraph.common.bus import TOPICS, Bus
from sentinelgraph.common.schema import Alert, Event, Severity
from sentinelgraph.detect.heartbeat import Heartbeat
from sentinelgraph.detect.sigma import SigmaEngine
from sentinelgraph.pipeline.normalize import PARSERS, Deduper, PIIMasker
from sentinelgraph.security.firewall import InjectionFirewall
from sentinelgraph.security.signing import SequenceTracker, verify_message
from sentinelgraph.store.events import EventStore
from sentinelgraph.store.graph import GraphStore


@dataclass
class ProcessorStats:
    received: int = 0
    accepted: int = 0
    bad_signature: int = 0
    seq_anomalies: int = 0
    seq_gaps: int = 0
    seq_replays: int = 0
    parse_errors: int = 0
    duplicates: int = 0
    pii_masked: int = 0
    injection_hits: int = 0
    seconds: float = 0.0
    by_source: Counter = field(default_factory=Counter)

    @property
    def events_per_sec(self) -> float:
        return self.accepted / self.seconds if self.seconds else 0.0


class StreamProcessor:
    def __init__(self, bus: Bus, key: bytes, store: EventStore, graph: GraphStore, sigma: SigmaEngine,
                 heartbeat: Heartbeat, firewall: InjectionFirewall, verify: bool = True) -> None:
        self.bus, self.key, self.store, self.graph = bus, key, store, graph
        self.sigma, self.hb, self.fw = sigma, heartbeat, firewall
        self.verify = verify
        self.assets: dict[str, str] = {}      # ip -> hostname (asset inventory)
        self.hb_interval_s = 600
        self._last_hb_check = None
        self.seq = SequenceTracker()
        self.masker = PIIMasker(key)
        self.dedupe = Deduper()
        self.stats = ProcessorStats()
        self.integrity_alerts: list[Alert] = []

    def _integrity_alert(self, sender: str, why: str, t) -> None:
        self.integrity_alerts.append(Alert(
            time=t, detector="integrity", rule_id="sg-int-001", title=f"Log integrity problem from {sender}: {why}",
            severity=Severity.high, mitre=["T1070", "T1562.001"], entities={"host": sender}))

    def process_batch(self, items: list[tuple[str, dict]]) -> tuple[list[Event], list[Alert]]:
        """items = (topic, signed message) in arrival order."""
        t0 = time.perf_counter()
        events: list[Event] = []
        alerts: list[Alert] = []
        for topic, m in items:
            parse = PARSERS[topic]
            self.stats.received += 1
            if self.verify and not verify_message(m, self.key):
                self.stats.bad_signature += 1
                self.bus.publish(TOPICS["deadletter"], {"reason": "bad_signature", "msg": m})
                continue
            try:
                e = parse(m["payload"])
            except (ValueError, KeyError, TypeError) as ex:
                self.stats.parse_errors += 1
                self.bus.publish(TOPICS["deadletter"], {"reason": f"parse: {ex}", "msg": m})
                continue
            if self.verify:
                issue = self.seq.check(f'{m["sender"]}|{topic}', m["seq"])
                if issue:
                    self.stats.seq_anomalies += 1
                    if issue.startswith("gap"):
                        self.stats.seq_gaps += 1
                    else:
                        self.stats.seq_replays += 1
                    self._integrity_alert(m["sender"], issue, e.time)
            e.seq = m.get("seq")
            if e.src_ip and not e.src_host:
                e.src_host = self.assets.get(e.src_ip)
            before = self.masker.masked
            self.masker.mask(e)
            self.stats.pii_masked += self.masker.masked - before
            if self.dedupe.is_dup(e):
                self.stats.duplicates += 1
                continue
            self.hb.observe(m["sender"], e.time)
            if self._last_hb_check is None or (e.time - self._last_hb_check).total_seconds() >= self.hb_interval_s:
                alerts.extend(self.hb.check(e.time))     # silence is checked every 10 min of stream time
                self._last_hb_check = e.time
            if self.fw.enabled:
                findings = self.fw.scan_event(e)
                if findings:
                    self.stats.injection_hits += 1
                    alerts.append(self.fw.alert_for(e, findings))
            events.append(e)
        events.sort(key=lambda e: e.time)
        for e in events:
            self.graph.add(e)
            alerts.extend(self.sigma.process(e))
        self.store.insert(events)
        alerts.extend(self.integrity_alerts)
        self.integrity_alerts = []
        self.stats.accepted += len(events)
        self.stats.by_source.update(e.source for e in events)
        self.stats.seconds += time.perf_counter() - t0
        for e in events:
            self.bus.publish(TOPICS["normalized"], {"event_id": e.event_id})
        return events, alerts

    def drain(self, batch: int = 5000) -> tuple[list[Event], list[Alert]]:
        """Consume every raw topic until empty and process in event-time order across topics."""
        all_msgs = []
        for topic in TOPICS["raw"]:
            while self.bus.lag(topic):
                all_msgs += [(topic, m) for m in self.bus.consume(topic, batch)]
        all_msgs.sort(key=lambda tm: (tm[1].get("payload", {}).get("_t", 0)))
        events, alerts = [], []
        for i in range(0, len(all_msgs), batch):
            ev, al = self.process_batch(all_msgs[i:i + batch])
            events += ev
            alerts += al
        return events, alerts
