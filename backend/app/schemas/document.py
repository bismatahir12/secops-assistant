import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class DocumentRead(BaseModel):
    id: uuid.UUID
    filename: str
    size_bytes: int
    chunk_count: int
    created_at: datetime

    model_config = {"from_attributes": True}


class AskRequest(BaseModel):
    question: str = Field(min_length=3, max_length=1000)
    top_k: int = Field(default=4, ge=1, le=8)


class Source(BaseModel):
    chunk_id: uuid.UUID
    document: str
    score: float
    text: str


class AskResponse(BaseModel):
    answer: str
    sources: list[Source]
    model: str
