import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class SystemCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    system_type: str = Field(default="generic", max_length=100)


class SystemRead(BaseModel):
    id: uuid.UUID
    name: str
    system_type: str
    created_at: datetime

    model_config = {"from_attributes": True}


class SystemCreated(SystemRead):
    """Returned only when a system is created or its token rotated: the token is never shown again."""

    webhook_token: str
    webhook_url: str
