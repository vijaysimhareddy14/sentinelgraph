"""A small Sigma rule engine (detection-as-code).

Supports the parts of the Sigma spec this project needs:
  * logsource  -> category (normalized class_name) / product (log source)
  * detection  -> named selections, field modifiers (contains, startswith, endswith, re, all,
                  gt, gte, lt, lte, cidr), lists = OR, and a boolean condition with
                  and / or / not / parentheses / "1 of sel*" / "all of sel*"
  * correlation (Sigma v2 style) -> event_count and value_count over a timespan, grouped by fields

Rules live as YAML in rules/ and are versioned in Git like code.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from sentinelgraph.common.schema import Alert, Event, Severity

PRODUCT_TO_SOURCE = {"windows": "sysmon", "linux": "auth", "zeek": "zeek", "aws": "cloudtrail"}

# ------------------------------------------------------------- field matching


def _match_value(actual: Any, expected: Any, mods: list[str]) -> bool:
    if actual is None:
        return expected is None
    numeric = {"gt", "gte", "lt", "lte"} & set(mods)
    if numeric:
        try:
            a, b = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        op = numeric.pop()
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False
    a, b = str(actual).lower(), str(expected).lower()
    if "re" in mods:
        return re.search(str(expected), str(actual), re.IGNORECASE) is not None
    if "contains" in mods:
        return b in a
    if "startswith" in mods:
        return a.startswith(b)
    if "endswith" in mods:
        return a.endswith(b)
    if "*" in b or "?" in b:
        return fnmatch.fnmatch(a, b)
    return a == b


def _match_selection(event: Event, selection: dict | list) -> bool:
    if isinstance(selection, list):  # list of maps = OR
        return any(_match_selection(event, s) for s in selection)
    for key, expected in selection.items():
        fname, *mods = key.split("|")
        actual = getattr(event, fname, None)
        values = expected if isinstance(expected, list) else [expected]
        if "all" in mods:
            if not all(_match_value(actual, v, mods) for v in values):
                return False
        elif not any(_match_value(actual, v, mods) for v in values):
            return False
    return True


# ------------------------------------------------------------- condition parser


def _tokenize(cond: str) -> list[str]:
    cond = re.sub(r"\b1 of\b", "1_of", cond)
    cond = re.sub(r"\ball of\b", "all_of", cond)
    return re.findall(r"\(|\)|[^\s()]+", cond)


def compile_condition(cond: str, names: list[str]) -> Callable[[dict[str, bool]], bool]:
    tokens = _tokenize(cond)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def expr():
        left = term()
        while peek() == "or":
            take()
            right = term()
            left = (lambda l, r: lambda s: l(s) or r(s))(left, right)
        return left

    def term():
        left = factor()
        while peek() == "and":
            take()
            right = factor()
            left = (lambda l, r: lambda s: l(s) and r(s))(left, right)
        return left

    def factor():
        tok = take()
        if tok == "not":
            inner = factor()
            return lambda s: not inner(s)
        if tok == "(":
            inner = expr()
            take()  # ")"
            return inner
        if tok in ("1_of", "all_of"):
            pattern = take()
            matched = [n for n in names if fnmatch.fnmatch(n, pattern)] if pattern != "them" else list(names)
            if tok == "1_of":
                return lambda s: any(s[n] for n in matched)
            return lambda s: all(s[n] for n in matched)
        if tok not in names:
            raise ValueError(f"unknown selection '{tok}' in condition '{cond}'")
        return lambda s, t=tok: s[t]

    fn = expr()
    if pos != len(tokens):
        raise ValueError(f"trailing tokens in condition '{cond}'")
    return fn


# ------------------------------------------------------------- rules


def _parse_timespan(s: str) -> int:
    m = re.fullmatch(r"(\d+)([smhd])", str(s))
    if not m:
        raise ValueError(f"bad timespan {s}")
    return int(m[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]


@dataclass
class SigmaRule:
    id: str
    title: str
    level: Severity
    tags: list[str]
    category: str | None
    source: str | None
    selections: dict[str, Any]
    condition: Callable[[dict[str, bool]], bool]
    correlation: dict | None = None
    falsepositives: list[str] = field(default_factory=list)

    @property
    def mitre(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]

    def matches(self, e: Event) -> bool:
        if self.category and e.class_name != self.category:
            return False
        if self.source and e.source != self.source:
            return False
        state = {n: _match_selection(e, sel) for n, sel in self.selections.items()}
        return self.condition(state)

    @classmethod
    def from_yaml(cls, doc: dict) -> "SigmaRule":
        det = dict(doc["detection"])
        cond = det.pop("condition")
        names = list(det.keys())
        ls = doc.get("logsource", {})
        return cls(
            id=doc["id"],
            title=doc["title"],
            level=Severity(doc.get("level", "medium")),
            tags=[t.lower() for t in doc.get("tags", [])],
            category=ls.get("category"),
            source=PRODUCT_TO_SOURCE.get(ls.get("product", ""), None),
            selections=det,
            condition=compile_condition(cond, names),
            correlation=doc.get("correlation"),
            falsepositives=doc.get("falsepositives", []),
        )


def load_rules(rules_dir: Path) -> list[SigmaRule]:
    rules = []
    for p in sorted(Path(rules_dir).glob("*.yml")):
        for doc in yaml.safe_load_all(p.read_text()):
            if doc:
                rules.append(SigmaRule.from_yaml(doc))
    return rules


class SigmaEngine:
    """Streams events through every rule; keeps sliding windows for correlation rules."""

    def __init__(self, rules: list[SigmaRule], max_evidence: int = 25) -> None:
        self.rules = rules
        self.max_evidence = max_evidence
        self.windows: dict[tuple, deque] = defaultdict(deque)
        self.cooldown: dict[tuple, float] = {}
        self.hits = defaultdict(int)

    def process(self, e: Event) -> list[Alert]:
        alerts = []
        for r in self.rules:
            if not r.matches(e):
                continue
            self.hits[r.id] += 1
            if not r.correlation:
                alerts.append(self._alert(r, [e]))
                continue
            a = self._correlate(r, e)
            if a:
                alerts.append(a)
        return alerts

    def _correlate(self, r: SigmaRule, e: Event) -> Alert | None:
        c = r.correlation
        span = _parse_timespan(c["timespan"])
        group = tuple(getattr(e, g, None) for g in c.get("group-by", []))
        key = (r.id, group)
        t = e.time.timestamp()
        win = self.windows[key]
        win.append(e)
        while win and t - win[0].time.timestamp() > span:
            win.popleft()
        cond = c["condition"]
        if c["type"] == "event_count":
            value = len(win)
        elif c["type"] == "value_count":
            value = len({getattr(x, cond["field"], None) for x in win})
        else:
            raise ValueError(f"unsupported correlation type {c['type']}")
        thr = cond.get("gte", cond.get("gt", 0) + 1)
        if value < thr:
            return None
        if t < self.cooldown.get(key, 0):  # already fired for this group in this window
            return None
        self.cooldown[key] = t + span
        evidence = list(win)[-self.max_evidence:]
        alert = self._alert(r, evidence)
        alert.count = value
        return alert

    def _alert(self, r: SigmaRule, evidence: list[Event]) -> Alert:
        ents: dict[str, str] = {}
        for ev in evidence:
            for k, v in ev.entity_keys().items():
                ents.setdefault(k, v)
        return Alert(
            time=evidence[-1].time,
            detector="sigma",
            rule_id=r.id,
            title=r.title,
            severity=r.level,
            mitre=r.mitre,
            entities=ents,
            event_ids=[x.event_id for x in evidence],
            evidence=evidence,
        )
