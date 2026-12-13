"""Secrets-management abstraction. The community edition encrypts secrets at
rest with Fernet; an external vault can be plugged in by implementing
``SecretBox``."""

from typing import Protocol

from cryptography.fernet import Fernet

from app.core.config import get_settings


class SecretBox(Protocol):
    def encrypt(self, data: bytes) -> bytes: ...
    def decrypt(self, token: bytes) -> bytes: ...


class FernetBox:
    def __init__(self, key: str) -> None:
        self._f = Fernet(key.encode())

    def encrypt(self, data: bytes) -> bytes:
        return self._f.encrypt(data)

    def decrypt(self, token: bytes) -> bytes:
        return self._f.decrypt(token)


_box: SecretBox | None = None


def get_box() -> SecretBox:
    global _box
    if _box is None:
        key = get_settings().encryption_key
        if key is None:
            raise RuntimeError("DMZ_ENCRYPTION_KEY is not set. Generate one with `dmzctl gen-key`.")
        _box = FernetBox(key.get_secret_value())
    return _box


def generate_key() -> str:
    return Fernet.generate_key().decode()
