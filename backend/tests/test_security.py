"""Regression tests for the 0.2.1 security review fixes."""

import gzip
import io
import json
import uuid

import pytest

from tests.conftest import login

API = "/api/v1"


# ---------------------------------------------------------------- secrets
def test_signing_key_must_be_set_in_every_environment():
    from pydantic import SecretStr

    from app.core.config import Settings, check_secrets

    for env in ("development", "production", "lab"):
        for key in ("change-me-in-production-please-32b", "CHANGE-ME", "short"):
            with pytest.raises(RuntimeError, match="DMZ_SECRET_KEY"):
                check_secrets(Settings(environment=env, secret_key=SecretStr(key), encryption_key=SecretStr("x" * 44)))
    check_secrets(Settings(environment="development", secret_key=SecretStr("k" * 48)))


def test_bootstrap_refuses_the_example_admin_password():
    from app.services.seed import check_bootstrap_password

    for pw in ("CHANGE-ME-at-least-12-chars", "change-me-please-now", "short"):
        with pytest.raises(RuntimeError, match="DMZ_BOOTSTRAP_ADMIN_PASSWORD"):
            check_bootstrap_password(pw)
    check_bootstrap_password("a real long password")


# ----------------------------------------------------------- user admin
def _user(client, headers, role: str) -> tuple[str, dict]:
    email = f"{role}-{uuid.uuid4().hex[:6]}@acme.example"
    r = client.post(f"{API}/users", json={"email": email, "role": role, "password": "initial-password-123"}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["id"], login(client, email, "initial-password-123")


def test_org_admin_cannot_change_a_super_admin(client, admin_headers):
    _, org_admin = _user(client, admin_headers, "org_admin")
    super_id = client.get(f"{API}/auth/me", headers=admin_headers).json()["user"]["id"]
    for body in ({"password": "attacker-chosen-password"}, {"is_active": False}, {"role": "viewer"}):
        r = client.patch(f"{API}/users/{super_id}", json=body, headers=org_admin)
        assert r.status_code == 403, (body, r.text)
    assert client.get(f"{API}/auth/me", headers=admin_headers).status_code == 200


def test_password_reset_and_role_change_end_sessions(client, admin_headers):
    for body in ({"password": "a-brand-new-password"}, {"role": "auditor"}, {"is_active": False}):
        email = f"sess-{uuid.uuid4().hex[:6]}@acme.example"
        r = client.post(f"{API}/users", json={"email": email, "role": "viewer", "password": "initial-password-123"}, headers=admin_headers)
        uid = r.json()["id"]
        tokens = client.post(f"{API}/auth/login", json={"email": email, "password": "initial-password-123"}).json()
        assert client.patch(f"{API}/users/{uid}", json=body, headers=admin_headers).status_code == 200
        assert client.post(f"{API}/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401, body


def test_profile_only_change_keeps_sessions(client, admin_headers):
    email = f"keep-{uuid.uuid4().hex[:6]}@acme.example"
    uid = client.post(
        f"{API}/users", json={"email": email, "role": "viewer", "password": "initial-password-123"}, headers=admin_headers
    ).json()["id"]
    tokens = client.post(f"{API}/auth/login", json={"email": email, "password": "initial-password-123"}).json()
    assert client.patch(f"{API}/users/{uid}", json={"full_name": "Renamed"}, headers=admin_headers).status_code == 200
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 200


# ------------------------------------------------------- scanner options
def test_nuclei_options_are_validated_and_rate_capped():
    from app.services.plugins.registry import get_plugin
    from app.services.scope import ScopeDefinition

    nuclei = get_plugin("nuclei")
    assert nuclei.validate_configuration({}) == []
    assert nuclei.validate_configuration({"rate_limit": 100000})
    assert nuclei.validate_configuration({"rate_limit": True})
    assert nuclei.validate_configuration({"severity": "critical,-t /tmp/evil"})
    assert nuclei.validate_configuration({"timeout_seconds": 10**9})
    assert nuclei.validate_configuration({"templates": "x"})
    scope = ScopeDefinition(["172.20.10.0/24"])
    (cmd, _), *_ = nuclei.build_commands(scope, ["172.20.10.5"], {"rate_limit": 5000, "max_rate": 20})
    assert cmd[cmd.index("-rl") + 1] == "20"


def test_nmap_timeouts_are_bounded():
    from app.services.plugins.base import job_timeout
    from app.services.plugins.registry import get_plugin

    nmap = get_plugin("nmap")
    assert nmap.validate_configuration({"timeout_seconds": 10**9})
    assert nmap.validate_configuration({"host_timeout_minutes": "1m --script=x"})
    assert nmap.validate_configuration({"skip_ping": "yes"})
    assert nmap.validate_configuration({"profile": "quick", "timeout_seconds": 600, "host_timeout_minutes": 5}) == []
    assert job_timeout({"timeout_seconds": 10**9}) == 3600


def test_nuclei_job_rate_limit_is_capped_by_scope(client, admin_headers, lab_env):
    s = client.post(
        f"{API}/scopes",
        json={"environment_id": lab_env["id"], "name": "rate-cap", "allowed_cidrs": ["172.20.10.0/24"], "max_rate": 25},
        headers=admin_headers,
    ).json()
    client.post(f"{API}/scopes/{s['id']}/approve", headers=admin_headers)
    job = {"environment_id": lab_env["id"], "scope_id": s["id"], "plugin": "nuclei", "targets": ["172.20.10.5"]}
    r = client.post(f"{API}/discovery/jobs", json={**job, "options": {"rate_limit": 100000}}, headers=admin_headers)
    assert r.status_code == 400 and "rate_limit" in r.text
    r = client.post(f"{API}/discovery/jobs", json={**job, "options": {"rate_limit": 9000}}, headers=admin_headers)
    assert r.status_code == 202, r.text
    assert r.json()["configuration"]["options"]["rate_limit"] == 25


# ------------------------------------------------------- shared intel
def test_only_super_admin_changes_shared_intelligence(client, admin_headers):
    _, org_admin = _user(client, admin_headers, "org_admin")
    kev = json.dumps({"vulnerabilities": []}).encode()
    files = {"file": ("kev.json", io.BytesIO(kev), "application/json")}
    r = client.post(f"{API}/intel/import", data={"feed": "kev"}, files=files, headers=org_admin)
    assert r.status_code == 403
    files = {"file": ("kev.json", io.BytesIO(kev), "application/json")}
    assert client.post(f"{API}/intel/import", data={"feed": "kev"}, files=files, headers=admin_headers).status_code == 200


def test_epss_gzip_bomb_is_rejected(client, admin_headers):
    from app.services.intel.feeds import _gunzip_limited

    bomb = gzip.compress(b"0" * (2 * 1024 * 1024))
    with pytest.raises(ValueError, match="exceeds"):
        _gunzip_limited(bomb, limit=1024 * 1024)
    assert _gunzip_limited(gzip.compress(b"cve,epss,percentile\n")) == b"cve,epss,percentile\n"
    files = {"file": ("epss.csv.gz", io.BytesIO(b"\x1f\x8bnot really gzip"), "application/gzip")}
    r = client.post(f"{API}/intel/import", data={"feed": "epss"}, files=files, headers=admin_headers)
    assert r.status_code == 400 and "gzip" in r.text


def test_non_cve_findings_do_not_share_records_across_organizations(client, admin_headers, other_org_headers):
    from app.core.db import SessionLocal
    from app.models.entities import Vulnerability
    from app.services.ingest import ingest
    from app.services.plugins.base import NormalizedVuln, ScanResult

    envs = []
    for h in (admin_headers, other_org_headers):
        r = client.post(f"{API}/environments", json={"name": f"iso-{uuid.uuid4().hex[:6]}"}, headers=h)
        envs.append(uuid.UUID(r.json()["id"]))
    tid = f"nuclei:tenant-test-{uuid.uuid4().hex[:6]}"
    with SessionLocal() as db:
        for env, text in zip(envs, ("Org A text", "Org B text"), strict=True):
            v = NormalizedVuln(target_ip="172.20.10.5", title=text, severity="high", source="nuclei", external_id=tid, description=text)
            ingest(db, env, ScanResult(vulns=[v]), source="import:nuclei")
        db.commit()
        rows = list(db.query(Vulnerability).filter(Vulnerability.external_id.like(f"%{tid}")))
    assert len(rows) == 2 and {r.description for r in rows} == {"Org A text", "Org B text"}
