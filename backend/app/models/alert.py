import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, ForeignKey, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Alert(Base):
    """
    A security alert raised by a monitored system (SIEM rule, IDS, EDR, ...).
    `raw_logs` holds the log lines that triggered it: the evidence the agent reads.
    """

    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    system_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("systems.id"), nullable=False, index=True
    )
    external_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    rule: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reported_severity: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    raw_logs: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # new -> triaged (agent investigated) -> resolved | false_positive (analyst decision)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="new", index=True)
    analyst_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now(), index=True
    )


class Investigation(Base):
    """One run of the agent against an alert. Kept as history; the newest one is 'current'."""

    __tablename__ = "investigations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    alert_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("alerts.id"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="completed")
    verdict: Mapped[str] = mapped_column(String(30), nullable=False, default="needs_review")
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    iocs: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    mitre: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    recommended_actions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    citations: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    tool_trace: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    model: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now()
    )
