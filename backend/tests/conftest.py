import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.database import Base, get_db
from app.main import app

# Tests must be offline and deterministic: use the rule-based analyst, no background jobs.
settings.llm_provider = "rule_based"
settings.auto_investigate_on_ingest = False

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine(TEST_DATABASE_URL, connect_args={"check_same_thread": False})
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    TestSessionLocal = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with TestSessionLocal() as session:
        yield session

    await engine.dispose()


@pytest_asyncio.fixture
async def client(db_session):
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac

    app.dependency_overrides.clear()


@pytest.fixture
def user_payload():
    return {"email": "analyst@example.com", "password": "supersecret123", "full_name": "Ana Lyst"}


async def _auth_headers(client, email: str) -> dict[str, str]:
    await client.post("/auth/signup", json={"email": email, "password": "supersecret123", "full_name": "T"})
    r = await client.post("/auth/login", data={"username": email, "password": "supersecret123"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest_asyncio.fixture
async def auth(client):
    return await _auth_headers(client, "analyst@example.com")


@pytest_asyncio.fixture
async def other_auth(client):
    return await _auth_headers(client, "intruder@example.com")


@pytest_asyncio.fixture
async def system(client, auth):
    r = await client.post("/systems", json={"name": "bastion", "system_type": "linux-server"}, headers=auth)
    return r.json()


@pytest_asyncio.fixture
async def runbooks(client, auth):
    for name in ("ssh-brute-force.md", "web-application-attack.md"):
        from pathlib import Path
        path = Path(__file__).resolve().parent.parent / "app" / "runbooks" / name
        r = await client.post("/documents", files={"file": (name, path.read_bytes(), "text/markdown")}, headers=auth)
        assert r.status_code == 201
