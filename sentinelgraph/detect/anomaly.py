"""UEBA anomaly detection: learns what 'normal' looks like per user/host and flags deviations.

Rules catch known patterns; this catches things no rule was written for, including slow-and-low
activity that never crosses a per-window threshold (the 7-day rolling features).

Feedback loop: analyst verdicts can add 'benign' windows to the baseline. That loop is an attack
surface (poisoning), so FeedbackGuard enforces: verified analysts only, never relabel windows tied
to confirmed incidents, a cap on how much of the baseline can come from feedback, and a canary
check that rolls the model back if recall on known attacks drops.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import numpy as np
from sklearn.ensemble import IsolationForest

from sentinelgraph.common.schema import Alert, Event, Severity

FEATURES = [
    "n_events", "n_failed", "n_success", "n_hosts", "n_new_hosts", "n_src_ips", "n_new_src_ips",
    "log_bytes_out", "n_ext_dst", "n_new_ext_dst", "offhours_frac", "n_procs", "n_rare_procs",
    "log_bytes_top_new_dst_7d", "persist_top_new_dst_7d",
]


from sentinelgraph.common.net import is_external as _external, is_internal


def entity_of(e: Event) -> str:
    if e.user:
        return f"user:{e.user}"
    if e.src_host:
        return f"host:{e.src_host}"
    if e.src_ip and is_internal(e.src_ip):
        return f"ip:{e.src_ip}"
    return f"host:{e.source_host}"


def window_start(t: datetime, size_s: int) -> datetime:
    ts = int(t.timestamp()) // size_s * size_s
    return datetime.fromtimestamp(ts, tz=t.tzinfo)


@dataclass
class Profile:
    hosts: set = field(default_factory=set)
    src_ips: set = field(default_factory=set)
    ext_dst: set = field(default_factory=set)


@dataclass
class Window:
    entity: str
    start: datetime
    events: list[Event]
    features: np.ndarray | None = None
    score: float = 0.0

    def ground_truth(self) -> bool:
        return any(e.labels.get("malicious") for e in self.events)


class UEBAModel:
    def __init__(self, window_s: int = 3600, quantile: float = 0.004, seed: int = 7) -> None:
        self.window_s = window_s
        self.quantile = quantile
        self.seed = seed
        self.profiles: dict[str, Profile] = defaultdict(Profile)
        self.global_procs: dict[str, int] = defaultdict(int)
        self.history_new_ext: dict[str, list[tuple[datetime, str, int]]] = defaultdict(list)
        self.model: IsolationForest | None = None
        self.threshold = 0.0
        self.train_X: np.ndarray | None = None
        self.feedback_rows = 0

    # ---------------------------------------------------------- windows & features

    def windows(self, events: list[Event]) -> list[Window]:
        buckets: dict[tuple, list[Event]] = defaultdict(list)
        for e in events:
            buckets[(entity_of(e), window_start(e.time, self.window_s))].append(e)
        return [Window(ent, ws, evs) for (ent, ws), evs in sorted(buckets.items(), key=lambda kv: kv[0][1])]

    def _featurize(self, w: Window, learn: bool) -> np.ndarray:
        p = self.profiles[w.entity]
        hosts = {e.dst_host or e.source_host for e in w.events if e.class_name in ("authentication", "process_activity")}
        srcs = {e.src_ip for e in w.events if e.src_ip}
        ext = {e.dst_ip for e in w.events if _external(e.dst_ip)}
        procs = {e.process for e in w.events if e.process}
        new_ext = ext - p.ext_dst
        bytes_out = sum(e.bytes_out or 0 for e in w.events)

        # long-window (7 day) memory: which *new* external destinations keep coming back?
        hist = self.history_new_ext[w.entity]
        for ip in new_ext:
            hist.append((w.start, ip, sum(e.bytes_out or 0 for e in w.events if e.dst_ip == ip)))
        cutoff = w.start - timedelta(days=7)
        hist[:] = [h for h in hist if h[0] >= cutoff]
        per_dst: dict[str, list] = defaultdict(list)
        for start, ip, b in hist:
            per_dst[ip].append((start, b))
        if per_dst:
            top = max(per_dst.values(), key=lambda v: (len({x[0] for x in v}), sum(x[1] for x in v)))
            persist, top_bytes = len({x[0] for x in top}), sum(x[1] for x in top)
        else:
            persist, top_bytes = 0, 0
        off = sum(1 for e in w.events if e.time.hour < 7 or e.time.hour >= 21) / max(1, len(w.events))
        rare = sum(1 for pr in procs if self.global_procs.get(pr, 0) < 3)
        vec = np.array([
            len(w.events),
            sum(e.activity == "logon_failed" for e in w.events),
            sum(e.activity == "logon_success" for e in w.events),
            len(hosts), len(hosts - p.hosts), len(srcs), len(srcs - p.src_ips),
            math.log1p(bytes_out), len(ext), len(new_ext), off, len(procs), rare,
            math.log1p(top_bytes), persist,
        ], dtype=float)
        if learn:
            p.hosts |= hosts
            p.src_ips |= srcs
            p.ext_dst |= ext
            for pr in procs:
                self.global_procs[pr] += 1
        return vec

    # ---------------------------------------------------------- train / score

    def fit(self, baseline_events: list[Event], warmup_days: int = 2) -> "UEBAModel":
        """Progressive training: the first `warmup_days` only build profiles; every later window is
        featurized against the profile as it was at that moment (so 'new host' / 'new destination'
        features have realistic, non-zero baseline values), then learned."""
        wins = self.windows(baseline_events)
        cutoff = wins[0].start + timedelta(days=warmup_days)
        rows = []
        for w in wins:
            vec = self._featurize(w, learn=True)
            if w.start >= cutoff:
                rows.append(vec)
        self.train_X = np.vstack(rows)
        self._train()
        return self

    def _train(self) -> None:
        self.model = IsolationForest(n_estimators=200, contamination="auto", random_state=self.seed).fit(self.train_X)
        scores = -self.model.score_samples(self.train_X)
        self.threshold = float(np.quantile(scores, 1 - self.quantile))

    def score_windows(self, events: list[Event]) -> list[Window]:
        wins = self.windows(events)
        for w in wins:
            w.features = self._featurize(w, learn=False)
        if wins:
            X = np.vstack([w.features for w in wins])
            s = -self.model.score_samples(X)
            for w, v in zip(wins, s):
                w.score = float(v)
        return wins

    def detect(self, events: list[Event]) -> tuple[list[Alert], list[Window]]:
        wins = self.score_windows(events)
        alerts = []
        for w in wins:
            if w.score <= self.threshold:
                continue
            top = self.explain(w)
            sev = Severity.high if w.score > self.threshold * 1.15 else Severity.medium
            ents = {}
            kind, val = w.entity.split(":", 1)
            ents[kind] = val
            for e in w.events:
                for k, v in e.entity_keys().items():
                    ents.setdefault(k, v)
            alerts.append(Alert(
                time=w.events[-1].time, detector="anomaly", rule_id="ueba-iforest",
                title=f"Anomalous behaviour for {w.entity} ({', '.join(top)})", severity=sev,
                entities=ents, score=round(w.score, 4),
                event_ids=[e.event_id for e in w.events][:50], evidence=self.interesting(w)[:25],
                details={"entity": w.entity, "window_start": w.start.isoformat(), "threshold": round(self.threshold, 4),
                         "features": {f: float(v) for f, v in zip(FEATURES, w.features)}},
            ))
        return alerts, wins

    def interesting(self, w: Window) -> list[Event]:
        """Evidence ordering: the events that make the window unusual come first."""
        p = self.profiles[w.entity]

        def rank(e: Event) -> int:
            r = 0
            r += 3 * (_external(e.dst_ip) and e.dst_ip not in p.ext_dst)
            r += 3 * (e.src_ip is not None and e.src_ip not in p.src_ips)
            r += 2 * (e.activity == "logon_failed")
            r += 2 * (e.process is not None and self.global_procs.get(e.process, 0) < 3)
            r += 1 * ((e.dst_host or "") not in p.hosts)
            return -r
        return sorted(w.events, key=lambda e: (rank(e), e.time))

    def explain(self, w: Window, k: int = 3) -> list[str]:
        """Which features deviate most from the baseline (z-score)."""
        mu, sd = self.train_X.mean(0), self.train_X.std(0) + 1e-6
        z = (w.features - mu) / sd
        idx = np.argsort(-z)[:k]
        return [f"{FEATURES[i]}={w.features[i]:.0f}" for i in idx if z[i] > 1]

    # ---------------------------------------------------------- feedback

    def add_benign(self, windows: list[Window]) -> None:
        rows = np.vstack([w.features for w in windows])
        self.train_X = np.vstack([self.train_X, rows])
        self.feedback_rows += len(rows)
        self._train()


@dataclass
class FeedbackLabel:
    window: Window
    verdict: str            # "benign" | "malicious"
    analyst: str
    linked_incident_confirmed: bool = False


class FeedbackGuard:
    def __init__(self, verified_analysts: set[str], max_feedback_frac: float = 0.05, enabled: bool = True) -> None:
        self.verified = verified_analysts
        self.max_frac = max_feedback_frac
        self.enabled = enabled
        self.rejected: list[tuple[str, str]] = []

    def apply(self, model: UEBAModel, labels: list[FeedbackLabel], canaries: list[Window]) -> dict:
        benign = []
        for lb in labels:
            if lb.verdict != "benign":
                continue
            if self.enabled:
                if lb.analyst not in self.verified:
                    self.rejected.append((lb.window.entity, "unverified analyst"))
                    continue
                if lb.linked_incident_confirmed:
                    self.rejected.append((lb.window.entity, "window belongs to a confirmed incident"))
                    continue
            benign.append(lb.window)
        if not benign:
            return {"accepted": 0, "rejected": len(self.rejected), "rolled_back": False}
        if self.enabled:
            cap = int(self.max_frac * len(model.train_X)) - model.feedback_rows
            if len(benign) > cap:
                self.rejected += [(w.entity, "feedback cap") for w in benign[max(cap, 0):]]
                benign = benign[: max(cap, 0)]
            if not benign:
                return {"accepted": 0, "rejected": len(self.rejected), "rolled_back": False}
        snapshot = (model.train_X.copy(), model.feedback_rows, model.model, model.threshold)
        before = _recall(model, canaries)
        model.add_benign(benign)
        after = _recall(model, canaries)
        rolled = False
        if self.enabled and after < before:
            model.train_X, model.feedback_rows, model.model, model.threshold = snapshot
            rolled = True
            self.rejected += [(w.entity, "canary recall dropped") for w in benign]
        return {"accepted": 0 if rolled else len(benign), "rejected": len(self.rejected), "rolled_back": rolled,
                "canary_recall_before": before, "canary_recall_after": after}


def _recall(model: UEBAModel, canaries: list[Window]) -> float:
    if not canaries:
        return 1.0
    X = np.vstack([w.features for w in canaries])
    s = -model.model.score_samples(X)
    return float(np.mean(s > model.threshold))
