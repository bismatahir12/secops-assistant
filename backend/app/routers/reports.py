import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.report import Report
from app.models.system import System
from app.models.user import User
from app.schemas.report import ReportCreate, ReportRead
from app.services import reports as svc

router = APIRouter(prefix="/reports", tags=["reports"])


@router.post("", response_model=ReportRead, status_code=201)
async def create_report(payload: ReportCreate, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Generate a security report (executive summary, open incidents, trends, follow-ups)."""
    scope = "All systems"
    if payload.system_id:
        system = await db.get(System, payload.system_id)
        if system is None or system.owner_id != user.id:
            raise HTTPException(status_code=404, detail="System not found")
        scope = system.name
    rows, invs = await svc.collect(db, user.id, payload.days, payload.system_id)
    stats = svc.build_stats(rows, invs)
    title = payload.title or f"Security report: {scope} (last {payload.days} days)"
    report = Report(owner_id=user.id, system_id=payload.system_id, title=title, period_days=payload.days,
                    markdown=svc.render_markdown(title, payload.days, rows, invs, stats), stats=stats)
    db.add(report)
    await db.commit()
    await db.refresh(report)
    return report


@router.get("", response_model=list[ReportRead])
async def list_reports(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    rows = await db.execute(select(Report).where(Report.owner_id == user.id).order_by(Report.created_at.desc()).limit(50))
    return list(rows.scalars().all())


@router.get("/{report_id}", response_model=ReportRead)
async def get_report(report_id: uuid.UUID, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    report = await db.get(Report, report_id)
    if report is None or report.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Report not found")
    return report
