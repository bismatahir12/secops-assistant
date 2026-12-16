from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.core.config import settings
from app.core.database import Base, engine
from app.models import Alert, Document, DocumentChunk, Investigation, Report, System, User  # noqa: F401
from app.routers import alerts, auth, dashboard, documents, reports, systems, webhooks

STATIC_DIR = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Dev-friendly auto-create. Once the schema stabilizes, switch to Alembic
    # migrations (`alembic upgrade head`) instead of create_all.
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(
    title=settings.app_name,
    description="AI-assisted alert triage: an agent investigates alerts with log parsing, threat intel, "
                "history correlation and your own runbooks (RAG), then reports on the results.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for r in (auth.router, systems.router, alerts.router, webhooks.router, documents.router, reports.router, dashboard.router):
    app.include_router(r)

app.mount("/app", StaticFiles(directory=STATIC_DIR, html=True), name="dashboard")


@app.get("/", include_in_schema=False)
async def root() -> RedirectResponse:
    return RedirectResponse("/app/")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
