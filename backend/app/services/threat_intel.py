"""
Threat-intel enrichment.

1. Classifies private/reserved addresses as internal (no external lookup needed).
2. Looks the indicator up in a bundled sample feed (works offline).
3. If ABUSEIPDB_API_KEY is configured, enriches public IPs with live reputation.
"""
from __future__ import annotations

import ipaddress
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx

from app.core.config import settings
from app.services.log_parser import is_internal_ip

FEED_PATH = Path(__file__).resolve().parent.parent / "data" / "threat_intel.json"


@lru_cache(maxsize=1)
def _feed() -> dict[str, Any]:
    return json.loads(FEED_PATH.read_text())["indicators"]


def classify(indicator: str) -> str:
    ind = indicator.strip()
    try:
        ipaddress.ip_address(ind)
        return "ip"
    except ValueError:
        pass
    if len(ind) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in ind):
        return "hash"
    return "domain"


async def _abuseipdb(ip: str) -> dict[str, Any] | None:
    if not settings.abuseipdb_api_key:
        return None
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            r = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
            )
            r.raise_for_status()
            d = r.json()["data"]
    except Exception:  # network / quota / auth problems must never break an investigation
        return None
    score = d.get("abuseConfidenceScore", 0)
    rep = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
    return {"reputation": rep, "confidence": score, "tags": [f"abuseipdb:{d.get('usageType') or 'unknown'}"],
            "note": f"AbuseIPDB: {d.get('totalReports', 0)} reports in 90 days, country {d.get('countryCode')}",
            "source": "abuseipdb"}


async def lookup(indicator: str) -> dict[str, Any]:
    ind = indicator.strip().lower() if classify(indicator) != "ip" else indicator.strip()
    kind = classify(ind)
    base: dict[str, Any] = {"indicator": ind, "type": kind}

    if kind == "ip":
        if is_internal_ip(ind):
            return {**base, "reputation": "internal", "tags": ["private-address"], "confidence": 100,
                    "note": "Private/loopback address: belongs to your own network, not an external attacker.",
                    "source": "address-classification"}

    hit = _feed().get(ind)
    if hit:
        return {**base, "reputation": hit["reputation"], "tags": hit["tags"], "confidence": hit["confidence"],
                "note": hit["note"], "source": "bundled-sample-feed"}

    if kind == "ip":
        live = await _abuseipdb(ind)
        if live:
            return {**base, **live}

    return {**base, "reputation": "unknown", "tags": [], "confidence": 0,
            "note": "No reputation data found. Absence of data is not proof the indicator is safe.",
            "source": "bundled-sample-feed"}
