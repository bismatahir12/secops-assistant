from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.user import User
from app.services import demo, reports as svc

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard/summary")
async def summary(days: int = Query(default=14, ge=1, le=90), user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> dict:
    rows, invs = await svc.collect(db, user.id, days)
    stats = svc.build_stats(rows, invs)
    today = datetime.now(timezone.utc).date()
    counts: dict[str, int] = {}
    for a, _ in rows:
        counts[a.created_at.date().isoformat()] = counts.get(a.created_at.date().isoformat(), 0) + 1
    timeline = [{"date": (today - timedelta(days=i)).isoformat(),
                 "count": counts.get((today - timedelta(days=i)).isoformat(), 0)} for i in range(days - 1, -1, -1)]
    open_inc = [(a, n, invs[a.id]) for a, n in rows if a.id in invs and invs[a.id].verdict == "true_positive"
                and a.status not in ("resolved", "false_positive")]
    investigated = stats["total_alerts"] - stats["uninvestigated"]
    fp = stats["by_verdict"].get("false_positive", 0)
    return {
        "days": days,
        "totals": {"alerts": stats["total_alerts"], "open_incidents": len(open_inc),
                   "uninvestigated": stats["uninvestigated"],
                   "false_positive_rate": round(fp / investigated, 2) if investigated else 0.0},
        "by_severity": stats["by_severity"], "by_verdict": stats["by_verdict"], "by_status": stats["by_status"],
        "timeline": timeline, "top_source_ips": stats["top_source_ips"], "top_rules": stats["top_rules"],
        "mitre": stats["mitre"],
        "open_incidents": [{"id": str(a.id), "title": a.title, "system": n, "severity": i.severity,
                            "source_ip": a.source_ip, "summary": i.summary[:240]}
                           for a, n, i in sorted(open_inc, key=lambda t: -svc.SEV_RANK.get(t[2].severity, 0))[:5]],
    }


@router.post("/demo/seed")
async def seed(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)) -> dict:
    """Load sample systems, alerts and runbooks into your account so you can explore the product."""
    return await demo.seed_demo(db, user.id)
