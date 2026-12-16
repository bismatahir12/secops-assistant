import ipaddress
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]
MAX_LOG_CHARS = 200_000


class AlertIngest(BaseModel):
    """Generic alert payload accepted by the webhook (and the UI's manual form)."""

    title: str = Field(min_length=1, max_length=500)
    rule: str | None = Field(default=None, max_length=255)
    severity: Severity = "medium"
    source_ip: str | None = None
    logs: str | list[str] = ""
    occurred_at: datetime | None = None
    external_id: str | None = Field(default=None, max_length=255)

    @field_validator("source_ip")
    @classmethod
    def _valid_ip(cls, v: str | None) -> str | None:
        if v in (None, ""):
            return None
        try:
            ipaddress.ip_address(v.strip())
        except ValueError:
            raise ValueError("source_ip must be a valid IPv4/IPv6 address")
        return v.strip()

    def log_text(self) -> str:
        text = "\n".join(self.logs) if isinstance(self.logs, list) else self.logs
        return text[:MAX_LOG_CHARS]


class AlertCreate(AlertIngest):
    system_id: uuid.UUID


class AlertUpdate(BaseModel):
    status: Literal["new", "triaged", "resolved", "false_positive"] | None = None
    analyst_note: str | None = Field(default=None, max_length=5000)


class InvestigationRead(BaseModel):
    id: uuid.UUID
    alert_id: uuid.UUID
    status: str
    verdict: str
    severity: str
    confidence: float
    summary: str
    iocs: dict[str, Any]
    mitre: list[dict[str, Any]]
    recommended_actions: list[dict[str, Any]]
    citations: list[dict[str, Any]]
    tool_trace: list[dict[str, Any]]
    model: str
    error: str | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class AlertRead(BaseModel):
    id: uuid.UUID
    system_id: uuid.UUID
    system_name: str | None = None
    title: str
    rule: str | None
    reported_severity: str
    source_ip: str | None
    status: str
    analyst_note: str | None = None
    occurred_at: datetime | None
    created_at: datetime
    # Summary of the newest investigation (None if never investigated)
    verdict: str | None = None
    severity: str | None = None
    confidence: float | None = None

    model_config = {"from_attributes": True}


class AlertDetail(AlertRead):
    raw_logs: str
    investigation: InvestigationRead | None = None
