import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.alert import Alert, Investigation
from app.models.system import System
from app.models.user import User
from app.schemas.alert import (AlertCreate, AlertDetail, AlertRead, AlertUpdate, InvestigationRead)
from app.services.agent import investigate_alert
from app.services.reports import latest_investigations

router = APIRouter(prefix="/alerts", tags=["alerts"])


async def owned_alert(db: AsyncSession, alert_id: uuid.UUID, user: User) -> tuple[Alert, System]:
    row = (await db.execute(
        select(Alert, System).join(System, System.id == Alert.system_id)
        .where(Alert.id == alert_id, System.owner_id == user.id))).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return row[0], row[1]


def _read(alert: Alert, system_name: str | None, inv: Investigation | None) -> dict:
    data = {c: getattr(alert, c) for c in AlertRead.model_fields if hasattr(alert, c)}
    data["system_name"] = system_name
    if inv and inv.status == "completed":
        data.update(verdict=inv.verdict, severity=inv.severity, confidence=inv.confidence)
    return data


@router.post("", response_model=AlertRead, status_code=201)
async def create_alert(payload: AlertCreate, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Manually add an alert (the UI's 'new alert' form). Machines should use the webhook instead."""
    system = await db.get(System, payload.system_id)
    if system is None or system.owner_id != user.id:
        raise HTTPException(status_code=404, detail="System not found")
    alert = Alert(system_id=system.id, title=payload.title, rule=payload.rule, reported_severity=payload.severity,
                  source_ip=payload.source_ip, raw_logs=payload.log_text(), occurred_at=payload.occurred_at,
                  external_id=payload.external_id)
    db.add(alert)
    await db.commit()
    await db.refresh(alert)
    return _read(alert, system.name, None)


@router.get("", response_model=list[AlertRead])
async def list_alerts(
    system_id: uuid.UUID | None = None,
    status: Literal["new", "triaged", "resolved", "false_positive"] | None = None,
    verdict: Literal["true_positive", "false_positive", "needs_review"] | None = None,
    q: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = (select(Alert, System.name).join(System, System.id == Alert.system_id)
             .where(System.owner_id == user.id).order_by(Alert.created_at.desc()))
    if system_id:
        query = query.where(Alert.system_id == system_id)
    if status:
        query = query.where(Alert.status == status)
    if q:
        like = f"%{q}%"
        query = query.where(Alert.title.ilike(like) | Alert.source_ip.ilike(like) | Alert.rule.ilike(like))
    if verdict:  # verdict lives on investigations: filter after the join below
        rows = (await db.execute(query)).all()
        invs = await latest_investigations(db, [a.id for a, _ in rows])
        rows = [(a, n) for a, n in rows if a.id in invs and invs[a.id].verdict == verdict and invs[a.id].status == "completed"]
        rows = rows[offset:offset + limit]
    else:
        rows = (await db.execute(query.limit(limit).offset(offset))).all()
        invs = await latest_investigations(db, [a.id for a, _ in rows])
    return [_read(a, n, invs.get(a.id)) for a, n in rows]


@router.get("/{alert_id}", response_model=AlertDetail)
async def get_alert(alert_id: uuid.UUID, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    alert, system = await owned_alert(db, alert_id, user)
    inv = (await latest_investigations(db, [alert.id])).get(alert.id)
    data = _read(alert, system.name, inv)
    data["raw_logs"] = alert.raw_logs
    data["investigation"] = InvestigationRead.model_validate(inv) if inv else None
    return data


@router.post("/{alert_id}/investigate", response_model=InvestigationRead)
async def investigate(alert_id: uuid.UUID, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Run the AI agent on this alert. Safe to call again: each run is kept as history."""
    alert, _ = await owned_alert(db, alert_id, user)
    return await investigate_alert(db, alert, user.id)


@router.get("/{alert_id}/investigations", response_model=list[InvestigationRead])
async def investigation_history(alert_id: uuid.UUID, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    alert, _ = await owned_alert(db, alert_id, user)
    rows = (await db.execute(select(Investigation).where(Investigation.alert_id == alert.id)
                             .order_by(Investigation.created_at.desc()))).scalars().all()
    return list(rows)


@router.patch("/{alert_id}", response_model=AlertRead)
async def update_alert(alert_id: uuid.UUID, payload: AlertUpdate, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Analyst decision: resolve, mark as false positive, or add a note."""
    alert, system = await owned_alert(db, alert_id, user)
    if payload.status is not None:
        alert.status = payload.status
    if payload.analyst_note is not None:
        alert.analyst_note = payload.analyst_note
    await db.commit()
    await db.refresh(alert)
    inv = (await latest_investigations(db, [alert.id])).get(alert.id)
    return _read(alert, system.name, inv)
