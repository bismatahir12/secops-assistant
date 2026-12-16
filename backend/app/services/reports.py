"""Security posture report: deterministic aggregation + readable Markdown."""
from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert, Investigation
from app.models.system import System

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


async def latest_investigations(db: AsyncSession, alert_ids: list[uuid.UUID]) -> dict[uuid.UUID, Investigation]:
    if not alert_ids:
        return {}
    rows = (await db.execute(
        select(Investigation).where(Investigation.alert_id.in_(alert_ids)).order_by(Investigation.created_at.asc())
    )).scalars().all()
    return {r.alert_id: r for r in rows}  # later rows overwrite earlier ones


async def collect(db: AsyncSession, owner_id: uuid.UUID, days: int, system_id: uuid.UUID | None = None):
    since = datetime.now(timezone.utc) - timedelta(days=days)
    q = (select(Alert, System.name).join(System, System.id == Alert.system_id)
         .where(System.owner_id == owner_id, Alert.created_at >= since))
    if system_id:
        q = q.where(Alert.system_id == system_id)
    rows = (await db.execute(q.order_by(Alert.created_at.desc()))).all()
    invs = await latest_investigations(db, [a.id for a, _ in rows])
    return rows, invs


def build_stats(rows, invs) -> dict[str, Any]:
    sev, verdicts, status, ips, rules, mitre = Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    uninvestigated = 0
    for a, _ in rows:
        inv = invs.get(a.id)
        status[a.status] += 1
        if a.rule:
            rules[a.rule] += 1
        if inv and inv.status == "completed":
            sev[inv.severity] += 1
            verdicts[inv.verdict] += 1
            for m in inv.mitre:
                mitre[f"{m['id']} {m.get('name', '')}".strip()] += 1
        else:
            sev[a.reported_severity] += 1
            uninvestigated += 1
        if a.source_ip and not (inv and inv.verdict == "false_positive"):
            ips[a.source_ip] += 1
    return {
        "total_alerts": len(rows), "uninvestigated": uninvestigated,
        "by_severity": dict(sev), "by_verdict": dict(verdicts), "by_status": dict(status),
        "top_source_ips": ips.most_common(5), "top_rules": rules.most_common(5), "mitre": mitre.most_common(8),
    }


def render_markdown(title: str, days: int, rows, invs, stats: dict[str, Any]) -> str:
    L: list[str] = [f"# {title}", "", f"Period: last {days} day(s). Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC.", ""]
    tp = stats["by_verdict"].get("true_positive", 0)
    fp = stats["by_verdict"].get("false_positive", 0)
    nr = stats["by_verdict"].get("needs_review", 0)
    open_incidents = [(a, n, invs[a.id]) for a, n in rows
                      if a.id in invs and invs[a.id].verdict == "true_positive" and a.status not in ("resolved", "false_positive")]
    open_incidents.sort(key=lambda t: -SEV_RANK.get(t[2].severity, 0))

    L += ["## Executive summary", ""]
    if not rows:
        L += ["No alerts were received in this period.", ""]
    else:
        investigated = len(rows) - stats["uninvestigated"]
        L.append(f"{len(rows)} alert(s) were received; {investigated} investigated by the agent. "
                 f"Outcome: **{tp} real threat(s)**, {fp} false positive(s), {nr} needing human review.")
        if open_incidents:
            worst = open_incidents[0]
            L.append(f"**{len(open_incidents)} confirmed incident(s) are still open**, the most severe being "
                     f"{worst[2].severity.upper()}: {worst[0].title} ({worst[1]}).")
        else:
            L.append("There are no open confirmed incidents.")
        if investigated:
            L.append(f"Noise reduction: {fp} of {investigated} investigated alerts ({round(100 * fp / investigated)}%) were safe to close as false positives.")
        if stats["uninvestigated"]:
            L.append(f"{stats['uninvestigated']} alert(s) have not been investigated yet.")
        L.append("")

    L += ["## Open confirmed incidents", ""]
    if not open_incidents:
        L += ["None.", ""]
    for a, sysname, inv in open_incidents[:10]:
        L += [f"### [{inv.severity.upper()}] {a.title}", f"System: {sysname}. Source IP: {a.source_ip or 'n/a'}. Confidence {round(inv.confidence * 100)}%.", "", inv.summary, ""]
        for act in inv.recommended_actions[:4]:
            L.append(f"- ({act['priority']}) {act['action']}")
        L.append("")

    L += ["## Alert volume", ""]
    for k in ("critical", "high", "medium", "low", "info"):
        if stats["by_severity"].get(k):
            L.append(f"- {k.capitalize()}: {stats['by_severity'][k]}")
    L.append("")
    if stats["top_source_ips"]:
        L += ["## Top source IPs (excluding false positives)", ""] + [f"- {ip}: {n} alert(s)" for ip, n in stats["top_source_ips"]] + [""]
    if stats["top_rules"]:
        L += ["## Noisiest detection rules", ""] + [f"- {r}: {n}" for r, n in stats["top_rules"]] + [""]
    if stats["mitre"]:
        L += ["## MITRE ATT&CK techniques observed", ""] + [f"- {t}: {n}" for t, n in stats["mitre"]] + [""]

    followups: list[str] = []
    for _, _, inv in open_incidents:
        for act in inv.recommended_actions:
            if act["priority"] in ("immediate", "soon") and act["action"] not in followups:
                followups.append(act["action"])
    if followups:
        L += ["## Recommended follow-ups", ""] + [f"- {f}" for f in followups[:8]] + [""]
    return "\n".join(L)
