from __future__ import annotations

import hashlib
import os
from typing import Protocol

from photo_vault.exceptions import ValidationError
from photo_vault.security import load_hmac_key_from_keyring, validate_hmac_key


class AuditKeyError(RuntimeError):
    """Raised when an audit HMAC key is missing, invalid, or misconfigured."""


class AuditSecretProvider(Protocol):
    def get_key(self) -> tuple[str, bytes]:
        """Return (key_id, 32-byte hmac_key)."""


class KeyringAuditSecretProvider:
    """Loads a 32-byte audit HMAC key from OS Keyring without generating secrets."""

    def __init__(self, service_name: str, key_id: str) -> None:
        self.service_name = service_name
        self.key_id = key_id

    def get_key(self) -> tuple[str, bytes]:
        try:
            key = load_hmac_key_from_keyring(self.service_name, self.key_id)
            key_bytes, clean_id = validate_hmac_key(key, self.key_id)
            return clean_id, key_bytes
        except ValidationError as exc:
            raise AuditKeyError(str(exc)) from exc


class EnvAuditSecretProvider:
    """Explicit env-var provider (hex-encoded 32-byte key) for controlled dev/CI runs."""

    def __init__(self, key_id: str, env_var: str = "FFS_AUDIT_HMAC_KEY_HEX") -> None:
        self.key_id = key_id
        self.env_var = env_var

    def get_key(self) -> tuple[str, bytes]:
        raw = os.getenv(self.env_var, "").strip()
        if not raw:
            raise AuditKeyError(f"Missing required audit key in env var {self.env_var}.")
        try:
            key = bytes.fromhex(raw)
        except ValueError as exc:
            raise AuditKeyError(f"{self.env_var} is not valid hex.") from exc
        try:
            key_bytes, clean_id = validate_hmac_key(key, self.key_id)
            return clean_id, key_bytes
        except ValidationError as exc:
            raise AuditKeyError(str(exc)) from exc


class StaticAuditSecretProvider:
    """Explicit key provider for unit tests only."""

    def __init__(self, key_id: str, key: bytes) -> None:
        try:
            key_bytes, clean_id = validate_hmac_key(key, key_id)
        except ValidationError as exc:
            raise AuditKeyError(str(exc)) from exc
        self._key_id = clean_id
        self._key = key_bytes

    def get_key(self) -> tuple[str, bytes]:
        return self._key_id, self._key


def key_fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:16]