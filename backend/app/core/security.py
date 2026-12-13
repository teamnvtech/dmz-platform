import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import bcrypt
import jwt

from app.core.config import get_settings

ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, hashed: str | None) -> bool:
    if not hashed:
        return False
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False


def _encode(claims: dict[str, Any]) -> str:
    return jwt.encode(claims, get_settings().secret_key.get_secret_value(), algorithm=ALGORITHM)


def create_access_token(user_id: uuid.UUID, org_id: uuid.UUID, role: str) -> str:
    now = datetime.now(UTC)
    exp = now + timedelta(minutes=get_settings().access_token_minutes)
    return _encode({"sub": str(user_id), "org": str(org_id), "role": role, "typ": "access", "iat": now, "exp": exp})


def create_refresh_token(user_id: uuid.UUID, token_id: uuid.UUID, expires: datetime) -> str:
    return _encode({"sub": str(user_id), "jti": str(token_id), "typ": "refresh", "exp": expires})


def decode_token(token: str, expected_type: str) -> dict[str, Any]:
    claims = jwt.decode(token, get_settings().secret_key.get_secret_value(), algorithms=[ALGORITHM])
    if claims.get("typ") != expected_type:
        raise jwt.InvalidTokenError("wrong token type")
    return claims


_jwks_client: jwt.PyJWKClient | None = None


def decode_oidc_token(token: str) -> dict[str, Any]:
    """Validate a token issued by the configured OIDC identity provider."""
    s = get_settings()
    if not (s.oidc_issuer and s.oidc_jwks_url):
        raise jwt.InvalidTokenError("OIDC not configured")
    global _jwks_client
    if _jwks_client is None:
        _jwks_client = jwt.PyJWKClient(s.oidc_jwks_url)
    key = _jwks_client.get_signing_key_from_jwt(token)
    return jwt.decode(token, key.key, algorithms=["RS256", "ES256"], audience=s.oidc_audience, issuer=s.oidc_issuer)
