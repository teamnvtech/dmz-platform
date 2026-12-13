"""Test configuration. Uses a real PostgreSQL database (DMZ_TEST_DATABASE_URL)
because the platform relies on PostgreSQL features (JSONB, triggers)."""

import os
import uuid
from pathlib import Path

import psycopg
import pytest
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "samples"
BASE_URL = os.environ.get("DMZ_TEST_DATABASE_URL", "postgresql+psycopg://dmz:dmz@localhost:5432/dmz_test")
os.environ.update(
    {
        "DMZ_DATABASE_URL": BASE_URL,
        "DMZ_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "DMZ_SECRET_KEY": "test-secret-key-that-is-long-enough-0123456789",
        "DMZ_TASKS_EAGER": "true",
        "DMZ_OFFLINE_MODE": "true",
        "DMZ_ENVIRONMENT": "test",
    }
)


def _recreate_db() -> None:
    url = BASE_URL.replace("postgresql+psycopg://", "postgresql://")
    dbname = url.rsplit("/", 1)[1]
    admin = url.rsplit("/", 1)[0] + "/postgres"
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
        conn.execute(f'CREATE DATABASE "{dbname}"')


@pytest.fixture(scope="session", autouse=True)
def database():
    _recreate_db()
    from alembic.config import Config

    from alembic import command

    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "alembic"))
    command.upgrade(cfg, "head")
    from app.core.db import SessionLocal
    from app.services.seed import seed_compliance

    with SessionLocal() as db:
        seed_compliance(db)
        db.commit()
    yield


@pytest.fixture(scope="session")
def client(database):
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c


def _admin(org_slug: str) -> tuple[str, str]:
    from app.core.db import SessionLocal
    from app.services.seed import create_admin

    email = f"admin-{uuid.uuid4().hex[:8]}@{org_slug}.example"
    pw = "correct horse battery staple"
    with SessionLocal() as db:
        create_admin(db, email, pw, org_name=org_slug.title(), org_slug=org_slug)
        db.commit()
    return email, pw


def login(client, email: str, pw: str) -> dict:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="session")
def admin_headers(client):
    return login(client, *_admin("acme"))


@pytest.fixture(scope="session")
def other_org_headers(client):
    return login(client, *_admin("globex"))


@pytest.fixture(scope="session")
def lab_env(client, admin_headers):
    """Environment with the demo lab zones from samples/firewalls/zones.json."""
    import json

    r = client.post("/api/v1/environments", json={"name": f"lab-{uuid.uuid4().hex[:6]}", "description": "demo lab"}, headers=admin_headers)
    assert r.status_code == 201, r.text
    env = r.json()
    zones = json.loads((SAMPLES / "firewalls" / "zones.json").read_text())["zones"]
    ids = {}
    for z in zones:
        r = client.post(
            "/api/v1/zones",
            json={
                "environment_id": env["id"],
                "name": z["name"],
                "zone_type": z["zone_type"],
                "cidr_ranges": z["cidrs"],
                "firewall_aliases": z["aliases"],
                "trust_level": z["trust_level"],
            },
            headers=admin_headers,
        )
        assert r.status_code == 201, r.text
        ids[z["name"]] = r.json()["id"]
    env["zones"] = ids
    return env
