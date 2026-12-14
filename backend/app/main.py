import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api.v1 import admin, assets, auth, discovery, environments, findings, firewalls, reporting, segmentation
from app.core.config import get_settings
from app.core.db import SessionLocal
from app.core.errors import install_error_handlers
from app.core.logging import configure_logging
from app.services.seed import bootstrap

log = logging.getLogger("dmz.api")
VERSION = "0.2.0"


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    configure_logging()
    s = get_settings()
    if s.environment == "production":
        key = s.secret_key.get_secret_value()
        if key.lower().startswith("change-me") or len(key) < 32:
            raise RuntimeError("DMZ_SECRET_KEY must be set to a random value of 32+ characters in production")
        if s.encryption_key is None or s.encryption_key.get_secret_value().lower().startswith("change-me"):
            raise RuntimeError("DMZ_ENCRYPTION_KEY must be set in production (generate with `dmzctl gen-key`)")
    with SessionLocal() as db:
        bootstrap(db)
    yield


app = FastAPI(
    title="NV Tech DMZ Security Platform API",
    version=VERSION,
    description="Open-source DMZ security posture and exposure intelligence platform (community edition).",
    lifespan=lifespan,
    docs_url="/api/docs",
    openapi_url="/api/v1/openapi.json",
    redoc_url=None,
)
install_error_handlers(app)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def observe(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    rid = request.headers.get("X-Request-ID") or uuid.uuid4().hex
    start = time.perf_counter()
    response = await call_next(request)
    response.headers.update(
        {
            "X-Request-ID": rid,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        }
    )
    log.info(
        "request",
        extra={
            "request_id": rid,
            "path": request.url.path,
            "status": response.status_code,
            "duration_ms": round((time.perf_counter() - start) * 1000, 1),
        },
    )
    return response


for r in (
    auth.router,
    admin.router,
    environments.router,
    assets.router,
    discovery.router,
    findings.router,
    firewalls.router,
    segmentation.router,
    reporting.router,
):
    app.include_router(r, prefix="/api/v1")


@app.get("/health", tags=["health"])
def health() -> dict:
    return {"status": "ok", "version": VERSION}


@app.get("/health/ready", tags=["health"])
def ready() -> dict:
    with SessionLocal() as db:
        db.execute(text("SELECT 1"))
    return {"status": "ready"}
