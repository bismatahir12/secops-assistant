"""
LLM access layer.

Two interchangeable clients implement the same `chat()` contract (OpenAI-style
messages + tool calling):

* GroqClient       : real LLM via Groq's OpenAI-compatible API (needs GROQ_API_KEY).
* RuleBasedClient  : an offline, deterministic "analyst" that drives the *same* tool
                     loop using fixed investigation logic. It makes the product work
                     with no API key, makes tests deterministic, and is the automatic
                     fallback if the LLM provider is down or rate-limited.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from app.core.config import settings

SEV_ORDER = ["info", "low", "medium", "high", "critical"]


class LLMError(Exception):
    pass


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    content: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLMClient(Protocol):
    name: str

    async def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse: ...


# --------------------------------------------------------------------------- Groq
class GroqClient:
    def __init__(self, api_key: str, model: str, base_url: str):
        self.api_key, self.model, self.base_url = api_key, model, base_url.rstrip("/")
        self.name = f"groq:{model}"

    async def chat(self, messages, tools=None) -> LLMResponse:
        body: dict[str, Any] = {"model": self.model, "messages": messages, "temperature": 0.1, "max_tokens": 1500}
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        last_err = "unknown error"
        async with httpx.AsyncClient(timeout=60) as client:
            for attempt in range(3):
                try:
                    r = await client.post(
                        f"{self.base_url}/chat/completions",
                        headers={"Authorization": f"Bearer {self.api_key}"},
                        json=body,
                    )
                except httpx.HTTPError as e:
                    last_err = f"network error: {e}"
                    await asyncio.sleep(1.5 * (attempt + 1))
                    continue
                if r.status_code == 429 or r.status_code >= 500:
                    last_err = f"HTTP {r.status_code}"
                    await asyncio.sleep(2 * (attempt + 1))
                    continue
                if r.status_code != 200:
                    raise LLMError(f"Groq HTTP {r.status_code}: {r.text[:300]}")
                msg = r.json()["choices"][0]["message"]
                calls = []
                for tc in msg.get("tool_calls") or []:
                    try:
                        args = json.loads(tc["function"].get("arguments") or "{}")
                    except json.JSONDecodeError:
                        args = {"_invalid_json": tc["function"].get("arguments")}
                    calls.append(ToolCall(tc["id"], tc["function"]["name"], args))
                return LLMResponse(msg.get("content"), calls)
        raise LLMError(f"Groq unavailable after retries ({last_err})")


# --------------------------------------------------------------------- Rule-based
def _tool_results(messages: list[dict[str, Any]]) -> dict[str, list[Any]]:
    out: dict[str, list[Any]] = {}
    for m in messages:
        if m.get("role") == "tool":
            try:
                out.setdefault(m["name"], []).append(json.loads(m["content"]))
            except (json.JSONDecodeError, KeyError):
                pass
    return out


def _alert_context(messages: list[dict[str, Any]]) -> dict[str, Any]:
    for m in messages:
        if m.get("role") == "user" and "ALERT_JSON:" in (m.get("content") or ""):
            blob = m["content"].split("ALERT_JSON:", 1)[1].split("END_ALERT_JSON", 1)[0]
            return json.loads(blob)
    return {}


ACTIONS: dict[str, list[tuple[str, str]]] = {
    "success_after_failures": [
        ("immediate", "Treat the account as compromised: disable it and force a password reset plus session/key revocation."),
        ("immediate", "Review everything the account did after the successful login (commands, files, new keys/users, outbound connections)."),
        ("soon", "Block the source IP at the firewall and enable MFA / key-only SSH authentication."),
    ],
    "brute_force": [
        ("immediate", "Block the offending source IP at the firewall or with fail2ban."),
        ("soon", "Disable SSH password authentication (key-only) and restrict SSH to a VPN or allow-list."),
    ],
    "password_spraying": [
        ("immediate", "Block the source IP and check the targeted accounts for any successful login."),
        ("soon", "Enforce MFA and account lockout/rate-limiting; alert on one IP failing against many accounts."),
    ],
    "root_login_attempts": [("soon", "Set PermitRootLogin no in sshd_config.")],
    "web_attack": [
        ("immediate", "Block the source IP at the WAF/firewall and review application logs for the targeted endpoints."),
        ("soon", "Patch/parameterise the targeted code paths and confirm no data was returned (check response sizes and DB logs)."),
    ],
    "scanner_user_agent": [("routine", "Rate-limit or block scanner user-agents at the WAF.")],
    "directory_scan": [("routine", "Add rate limiting for repeated 404s and make sure sensitive paths are not exposed.")],
    "port_scan": [("routine", "Block the scanning IP; verify only intended ports are exposed externally.")],
    "encoded_powershell": [("immediate", "Isolate the host from the network and capture the decoded PowerShell payload for analysis.")],
    "download_cradle": [("immediate", "Isolate the host, identify the downloaded file/URL and block the destination domain/IP.")],
    "credential_dumping": [("immediate", "Isolate the host and reset credentials of every account that logged on to it, including privileged ones.")],
    "shadow_copy_deletion": [("immediate", "Isolate the host NOW, protect backups (disconnect/immutable copies) and start ransomware response.")],
    "reverse_shell": [("immediate", "Isolate the host and block the destination of the outbound connection; preserve memory/disk for forensics.")],
    "possible_ransomware_precursor": [("immediate", "Start the ransomware runbook: isolate affected hosts, verify backups are intact and offline, notify management.")],
    "recon_commands": [("soon", "Confirm with the user/admin whether this activity was expected; review the account's recent sessions.")],
}
MITRE_NAMES = {
    "T1110.001": "Brute Force: Password Guessing", "T1110.003": "Brute Force: Password Spraying",
    "T1078": "Valid Accounts", "T1190": "Exploit Public-Facing Application", "T1595": "Active Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning", "T1046": "Network Service Discovery",
    "T1059.001": "Command and Scripting Interpreter: PowerShell", "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1105": "Ingress Tool Transfer", "T1003": "OS Credential Dumping", "T1490": "Inhibit System Recovery",
    "T1486": "Data Encrypted for Impact", "T1087": "Account Discovery",
}


class RuleBasedClient:
    name = "rule-based-analyst"

    async def chat(self, messages, tools=None) -> LLMResponse:
        ctx = _alert_context(messages)
        res = _tool_results(messages)

        if "parse_logs" not in res:
            return LLMResponse(None, [ToolCall(_id(), "parse_logs", {})])

        if "search_runbooks" not in res:
            parsed = res["parse_logs"][0]
            calls: list[ToolCall] = []
            indicators: list[str] = []
            if ctx.get("source_ip"):
                indicators.append(ctx["source_ip"])
            for key in ("ips", "hashes", "domains"):
                indicators += parsed["iocs"].get(key, [])
            seen: set[str] = set()
            for ind in indicators:
                if ind not in seen and len(seen) < 8:
                    seen.add(ind)
                    calls.append(ToolCall(_id(), "threat_intel_lookup", {"indicator": ind}))
            types = [f["type"].replace("_", " ") for f in parsed["findings"][:3]]
            query = " ".join(types) or (ctx.get("rule") or ctx.get("title") or "security alert triage")
            calls.append(ToolCall(_id(), "search_runbooks", {"query": query, "top_k": 3}))
            ip = ctx.get("source_ip") or (parsed["top_source_ips"][0]["ip"] if parsed["top_source_ips"] else None)
            if ip:
                calls.append(ToolCall(_id(), "get_alert_history", {"source_ip": ip}))
            return LLMResponse(None, calls)

        return LLMResponse(None, [ToolCall(_id(), "submit_verdict", self._verdict(ctx, res))])

    @staticmethod
    def _verdict(ctx: dict[str, Any], res: dict[str, list[Any]]) -> dict[str, Any]:
        parsed = res["parse_logs"][0]
        findings = parsed["findings"]
        intel = {r["indicator"]: r for r in res.get("threat_intel_lookup", []) if "indicator" in r}
        history = (res.get("get_alert_history") or [{}])[0]
        runbooks = (res.get("search_runbooks") or [{"results": []}])[0].get("results", [])

        material = [f for f in findings if f["severity"] != "info"]
        malicious = [i for i, r in intel.items() if r.get("reputation") == "malicious"]
        suspicious = [i for i, r in intel.items() if r.get("reputation") == "suspicious"]
        top = max((SEV_ORDER.index(f["severity"]) for f in material), default=0)

        if material:
            severity_idx = top + (1 if malicious and top < 4 else 0)
        else:
            severity_idx = 1 if (malicious or suspicious) else 0
        severity = SEV_ORDER[severity_idx]

        if top >= 3:
            verdict, conf = "true_positive", 0.75 + (0.12 if malicious else 0) + (0.05 if history.get("previous_alerts", 0) else 0)
        elif material and (malicious or top == 2):
            verdict, conf = ("true_positive", 0.72) if malicious else ("needs_review", 0.55)
        elif malicious or suspicious:
            verdict, conf = "needs_review", 0.5
        else:
            verdict, conf = "false_positive", 0.8 if findings else 0.65
        conf = round(min(conf, 0.97), 2)

        parts: list[str] = []
        if material:
            parts += [f["detail"] for f in material[:4]]
        elif findings:
            parts += [f["detail"] for f in findings[:2]]
        else:
            parts.append(f"No attack pattern was found in the {parsed['line_count']} log line(s) attached to this alert.")
        if malicious:
            notes = "; ".join(f"{i} ({', '.join(intel[i].get('tags', []))})" for i in malicious[:3])
            parts.append(f"Threat intel flags {notes} as malicious.")
        elif suspicious:
            parts.append(f"Threat intel marks {', '.join(suspicious[:3])} as suspicious.")
        internal_only = intel and all(r.get("reputation") == "internal" for r in intel.values())
        if internal_only:
            parts.append("All involved addresses are internal, so this is not an external attacker.")
        if history.get("previous_alerts"):
            parts.append(f"{history['source_ip']} triggered {history['previous_alerts']} earlier alert(s) in the last {history['days']} days.")
        if verdict == "false_positive":
            parts.append("Most likely benign activity; no containment needed. Consider tuning the rule that fired.")
        summary = " ".join(parts)

        actions: list[dict[str, str]] = []
        seen_a: set[str] = set()
        for f in findings:
            for prio, act in ACTIONS.get(f["type"], []):
                if act not in seen_a:
                    seen_a.add(act)
                    actions.append({"priority": prio, "action": act})
        if verdict == "false_positive":
            actions = [{"priority": "routine", "action": "Close the alert as a false positive and, if it recurs, tune the detection threshold."}]
        elif not actions:
            actions = [{"priority": "soon", "action": "Review the attached logs manually and confirm the activity with the asset owner."}]
        order = {"immediate": 0, "soon": 1, "routine": 2}
        actions.sort(key=lambda a: order[a["priority"]])

        techniques = sorted({f["mitre"] for f in material if f.get("mitre")})
        return {
            "verdict": verdict, "severity": severity, "confidence": conf, "summary": summary,
            "mitre_techniques": techniques, "recommended_actions": actions[:8],
            "citation_chunk_ids": [h["chunk_id"] for h in runbooks[:2]],
        }


def _id() -> str:
    return "call_" + uuid.uuid4().hex[:10]


def get_llm() -> LLMClient:
    provider = settings.llm_provider.lower()
    if provider == "rule_based" or (provider == "auto" and not settings.groq_api_key):
        return RuleBasedClient()
    if not settings.groq_api_key:
        raise LLMError("LLM_PROVIDER=groq but GROQ_API_KEY is not set")
    return GroqClient(settings.groq_api_key, settings.groq_model, settings.groq_base_url)
