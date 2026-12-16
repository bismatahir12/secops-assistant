import hashlib
import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.system import System
from app.models.user import User
from app.schemas.system import SystemCreate, SystemCreated, SystemRead

router = APIRouter(prefix="/systems", tags=["systems"])


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _created(system: System, token: str, request: Request) -> SystemCreated:
    base = str(request.base_url).rstrip("/")
    return SystemCreated(
        id=system.id, name=system.name, system_type=system.system_type, created_at=system.created_at,
        webhook_token=token, webhook_url=f"{base}/webhooks/{system.id}/alerts",
    )


@router.post("", response_model=SystemCreated, status_code=201)
async def connect_system(
    payload: SystemCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> SystemCreated:
    """Register a source of alerts. The response contains the webhook token, shown only once."""
    token = "whk_" + secrets.token_urlsafe(32)
    system = System(
        owner_id=current_user.id, name=payload.name, system_type=payload.system_type,
        webhook_token_hash=hash_token(token),
    )
    db.add(system)
    await db.commit()
    await db.refresh(system)
    return _created(system, token, request)


@router.get("", response_model=list[SystemRead])
async def list_systems(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[System]:
    result = await db.execute(select(System).where(System.owner_id == current_user.id).order_by(System.created_at))
    return list(result.scalars().all())


@router.post("/{system_id}/rotate-token", response_model=SystemCreated)
async def rotate_token(
    system_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> SystemCreated:
    system = await db.get(System, system_id)
    if system is None or system.owner_id != current_user.id:
        raise HTTPException(status_code=404, detail="System not found")
    token = "whk_" + secrets.token_urlsafe(32)
    system.webhook_token_hash = hash_token(token)
    await db.commit()
    await db.refresh(system)
    return _created(system, token, request)
