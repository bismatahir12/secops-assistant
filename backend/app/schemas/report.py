import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ReportCreate(BaseModel):
    system_id: uuid.UUID | None = None
    days: int = Field(default=7, ge=1, le=90)
    title: str | None = Field(default=None, max_length=255)


class ReportRead(BaseModel):
    id: uuid.UUID
    system_id: uuid.UUID | None
    title: str
    period_days: int
    markdown: str
    stats: dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}
