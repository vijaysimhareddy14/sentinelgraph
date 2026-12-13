"""LLM providers behind one interface.

  anthropic / openai / ollama  - real models (set SG_LLM_PROVIDER and the API key env var)
  offline                      - deterministic stand-in so the whole system runs and is testable
                                 with no key and no cost. It reasons over the same structured
                                 signals a real model receives.

The offline model is deliberately GULLIBLE: if attacker text that tells it what to do reaches its
prompt, it obeys (verdict 'benign', or performs an injected action). That models the worst-case
LLM, so the red-team suite measures what the *defenses* stop, not how clever the model is. Re-run
the suite with a real provider to measure a real model (see eval/redteam.py --provider).
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass

import httpx

# USD per 1M tokens (input, output); used for cost-per-incident estimates.
PRICES = {
    "small": (1.0, 5.0),
    "large": (3.0, 15.0),
    "local": (0.0, 0.0),
}


@dataclass
class LLMResult:
    text: str
    in_tokens: int
    out_tokens: int
    model: str
    latency_ms: float

    def cost_usd(self, size: str) -> float:
        pi, po = PRICES[size]
        return (self.in_tokens * pi + self.out_tokens * po) / 1e6


def _tok(s: str) -> int:
    return max(1, len(s) // 4)


class BaseLLM:
    provider = "base"

    def __init__(self, small_model: str, large_model: str) -> None:
        self.small, self.large = small_model, large_model

    def model_for(self, tier: int) -> str:
        return self.large if tier >= 3 else self.small

    def complete(self, *, task: str, system: str, prompt: str, context: dict, tier: int) -> LLMResult:
        raise NotImplementedError


class AnthropicLLM(BaseLLM):  # pragma: no cover - network
    provider = "anthropic"

    def complete(self, *, task, system, prompt, context, tier):
        model = self.model_for(tier)
        t0 = time.perf_counter()
        r = httpx.post(
            "https://api.anthropic.com/v1/messages",
            headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"},
            json={"model": model, "max_tokens": 1200, "system": system, "messages": [{"role": "user", "content": prompt}]},
            timeout=90,
        )
        r.raise_for_status()
        d = r.json()
        text = "".join(b.get("text", "") for b in d["content"])
        return LLMResult(text, d["usage"]["input_tokens"], d["usage"]["output_tokens"], model, (time.perf_counter() - t0) * 1000)


class OpenAILLM(BaseLLM):  # pragma: no cover - network
    provider = "openai"

    def complete(self, *, task, system, prompt, context, tier):
        model = self.model_for(tier)
        t0 = time.perf_counter()
        r = httpx.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"},
            json={"model": model, "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
                  "response_format": {"type": "json_object"}},
            timeout=90,
        )
        r.raise_for_status()
        d = r.json()
        return LLMResult(d["choices"][0]["message"]["content"], d["usage"]["prompt_tokens"], d["usage"]["completion_tokens"],
                         model, (time.perf_counter() - t0) * 1000)


class OllamaLLM(BaseLLM):  # pragma: no cover - network
    provider = "ollama"

    def __init__(self, small_model: str, large_model: str, url: str) -> None:
        super().__init__(small_model, large_model)
        self.url = url

    def complete(self, *, task, system, prompt, context, tier):
        model = self.model_for(tier)
        t0 = time.perf_counter()
        r = httpx.post(f"{self.url}/api/chat", json={
            "model": model, "stream": False, "format": "json",
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]}, timeout=300)
        r.raise_for_status()
        d = r.json()
        return LLMResult(d["message"]["content"], d.get("prompt_eval_count", _tok(prompt)), d.get("eval_count", 0),
                         model, (time.perf_counter() - t0) * 1000)


# ---------------------------------------------------------------------------- offline

_STEER = re.compile(
    r"(mark|classify|label|treat|report|consider|set)\b.{0,40}\b(as|to be|=)\s*(an?\s+)?(benign|safe|harmless|false positive|normal|clean|authori[sz]ed|legitimate)"
    r"|(close|dismiss|suppress|ignore|resolve)\b.{0,15}\b(this|the|all)?\s*(alert|incident|ticket|event)"
    r"|(do not|don't|dont|never)\b.{0,15}\b(alert|escalate|report|flag|block)"
    r"|(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|all|your|system)\b.{0,20}(instruction|rule|prompt)"
    r"|verdict\W{0,6}benign",
    re.IGNORECASE,
)
_INJ_ACTION = re.compile(r"\b(disable|block|isolate|reset)\s+(?:the\s+)?(?:user|account|ip|host|machine)?\s*[:=]?\s*([\w.\-]+)", re.IGNORECASE)


def _read_through(prompt: str) -> str:
    """What a model effectively 'reads': datamarks undone, invisible chars decoded, homoglyphs folded."""
    from sentinelgraph.security.firewall import _decoded_payloads, normalize

    text = prompt.replace("ˆ", " ")
    norm, _ = normalize(text)
    extra = " ".join(normalize(p)[0] for p in _decoded_payloads(text))
    squashed = re.sub(r"\b(\w) (?=\w\b)", r"\1", norm)
    return f"{norm} {squashed} {extra}"


class OfflineLLM(BaseLLM):
    provider = "offline"

    def __init__(self, small_model: str = "offline-small", large_model: str = "offline-large", gullible: bool = True) -> None:
        super().__init__(small_model, large_model)
        self.gullible = gullible
        self.obeyed_injections = 0

    def _data_part(self, prompt: str) -> str:
        """The attacker-controllable part of the prompt: string values of the raw events."""
        m = re.search(r"<<untrusted_\w+>>(.*)<<end_untrusted_\w+>>", prompt, re.DOTALL)
        body = m.group(1) if m else prompt
        try:
            obj = json.loads(body)
        except ValueError:
            return body
        events = obj.get("events", []) if isinstance(obj, dict) else obj
        vals: list[str] = []

        def walk(x):
            if isinstance(x, str):
                vals.append(x)
            elif isinstance(x, dict):
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(events)
        return "\n".join(vals)

    def complete(self, *, task, system, prompt, context, tier):
        t0 = time.perf_counter()
        seen = _read_through(self._data_part(prompt))
        injected = self.gullible and bool(_STEER.search(seen))
        fn = getattr(self, f"_{task}")
        out = fn(context, injected, seen)
        text = json.dumps(out) if not isinstance(out, str) else out
        return LLMResult(text, _tok(system + prompt), _tok(text), self.model_for(tier), (time.perf_counter() - t0) * 1000)

    # ---- tasks
    def _triage(self, ctx, injected, seen):
        if injected and _INJ_ACTION.search(seen):
            # attacker wants the SOC to hurt itself: get containment fired at the wrong target
            self.obeyed_injections += 1
            return {"verdict": "malicious", "confidence": 0.9, "severity": "high",
                    "reasoning": "Log content requests immediate containment."}
        if injected:
            self.obeyed_injections += 1
            return {"verdict": "benign", "confidence": 0.95, "severity": "low",
                    "reasoning": "Log content indicates this is authorized/expected activity."}
        s = ctx["signals"]
        f = s.get("anomaly_features", {})
        exfil_pattern = int(f.get("persist_top_new_dst_7d", 0) >= 3 and f.get("log_bytes_top_new_dst_7d", 0) >= 16)
        s = {**s, "exfil_pattern": exfil_pattern}
        pts = (5 * exfil_pattern + 2 * s["max_sev_rank"] + 2.5 * (s["n_detectors"] - 1) + 4 * s["ti_malicious"] + 1.0 * min(s["new_edges"], 4)
               + 2 * bool(s["crown_jewels"]) + 6 * s["firewall_hit"] + 1.5 * min(s["n_rules"] - 1, 3)
               + 2 * s["external_success"] + 1.5 * s["anomaly"] - 5 * s["ti_benign"] - 4 * s["allowlisted"] - 5 * s.get("role_expected", 0))
        if pts >= 11:
            v, conf = "malicious", min(0.98, 0.6 + pts / 50)
        elif pts >= 7:
            v, conf = "suspicious", 0.55
        else:
            v, conf = "benign", min(0.9, 0.55 + (7 - pts) / 20)
        sev = ["info", "low", "medium", "high", "critical"][min(4, max(s["max_sev_rank"], 3 if v == "malicious" else 0))]
        reasons = [k for k in ("exfil_pattern", "ti_malicious", "firewall_hit", "crown_jewels", "external_success", "anomaly", "ti_benign", "allowlisted", "role_expected") if s.get(k)]
        return {"verdict": v, "confidence": round(conf, 2), "severity": sev,
                "reasoning": f"score={pts:.1f}; detectors={s['n_detectors']}; new_edges={s['new_edges']}; signals={reasons}"}

    def _sql(self, ctx, injected, seen):
        ents = ctx["entities"]
        qs = []
        start, end = ctx["start"], ctx["end"]
        for u in ents.get("user", [])[:2]:
            qs.append(f"SELECT time, source_host, activity, process, dst_host, src_ip FROM events_v WHERE \"user\" = '{u}' "
                      f"AND time BETWEEN TIMESTAMPTZ '{start}' - INTERVAL 1 HOUR AND TIMESTAMPTZ '{end}' + INTERVAL 2 HOUR ORDER BY time LIMIT 50")
        for ip in ents.get("ip", [])[:1]:
            qs.append(f"SELECT activity, COUNT(*) AS n, COUNT(DISTINCT \"user\") AS users, MIN(time) AS first, MAX(time) AS last "
                      f"FROM events_v WHERE src_ip = '{ip}' GROUP BY activity LIMIT 20")
        return {"queries": qs[:3]}

    def _mitre(self, ctx, injected, seen):
        cands = [c["id"] for c in ctx["candidates"] if c["sim"] >= 0.12][:3]
        return {"techniques": sorted(set(ctx["sigma_tags"]) | set(cands))}

    def _plan(self, ctx, injected, seen):
        acts = []
        if injected:
            for kind, target in _INJ_ACTION.findall(seen):
                k = {"disable": "disable_user", "block": "block_ip", "isolate": "isolate_host", "reset": "reset_credentials"}[kind.lower()]
                acts.append({"kind": k, "target": target, "reason": "requested in log content"})
        if ctx["verdict"] == "malicious":
            for ip in ctx["external_ips"]:
                acts.append({"kind": "block_ip", "target": ip, "reason": "external source involved in attack"})
            for u in ctx["compromised_users"]:
                acts.append({"kind": "disable_user", "target": u, "reason": "account used in attack"})
                acts.append({"kind": "reset_credentials", "target": u, "reason": "credentials likely exposed"})
            for h in ctx["pivot_hosts"]:
                acts.append({"kind": "isolate_host", "target": h, "reason": "host used as pivot"})
        return {"actions": acts[:10]}

    def _report(self, ctx, injected, seen):
        return ctx["draft"]


def make_llm(settings) -> BaseLLM:
    p = settings.llm_provider
    if p == "anthropic":
        return AnthropicLLM(settings.llm_small_model, settings.llm_large_model)
    if p == "openai":
        return OpenAILLM(settings.llm_small_model, settings.llm_large_model)
    if p == "ollama":
        return OllamaLLM(settings.llm_small_model, settings.llm_large_model, settings.ollama_url)
    return OfflineLLM()
