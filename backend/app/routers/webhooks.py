import hmac
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal, get_db
from app.models.alert import Alert
from app.models.system import System
from app.routers.systems import hash_token
from app.schemas.alert import AlertIngest

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


async def _auto_investigate(alert_id: uuid.UUID, owner_id: uuid.UUID) -> None:
    from app.services.agent import investigate_alert

    async with AsyncSessionLocal() as db:
        alert = await db.get(Alert, alert_id)
        if alert is not None:
            await investigate_alert(db, alert, owner_id)


@router.post("/{system_id}/alerts", status_code=202)
async def ingest_alert(
    system_id: uuid.UUID,
    payload: AlertIngest,
    background: BackgroundTasks,
    x_webhook_token: str = Header(default=""),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Machine-to-machine alert ingestion. Authenticate with the `X-Webhook-Token` header
    issued when the system was connected. If the payload carries an `external_id` that was
    already received, the original alert is returned (idempotent retries, no duplicates).
    """
    system = await db.get(System, system_id)
    supplied = hash_token(x_webhook_token) if x_webhook_token else ""
    if system is None or not system.webhook_token_hash or not hmac.compare_digest(system.webhook_token_hash, supplied):
        raise HTTPException(status_code=401, detail="Invalid system or webhook token")

    if payload.external_id:
        dup = (await db.execute(select(Alert).where(Alert.system_id == system.id, Alert.external_id == payload.external_id))).scalars().first()
        if dup:
            return {"alert_id": str(dup.id), "duplicate": True, "auto_investigation": False}

    alert = Alert(system_id=system.id, title=payload.title, rule=payload.rule, reported_severity=payload.severity,
                  source_ip=payload.source_ip, raw_logs=payload.log_text(), occurred_at=payload.occurred_at,
                  external_id=payload.external_id)
    db.add(alert)
    await db.commit()
    await db.refresh(alert)
    if settings.auto_investigate_on_ingest:
        background.add_task(_auto_investigate, alert.id, system.owner_id)
    return {"alert_id": str(alert.id), "duplicate": False, "auto_investigation": settings.auto_investigate_on_ingest}
