"""Cryptographic helpers, Argon2id password hashing, CSRF, and login rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def hash_password(plain_password: str) -> str:
    if len(plain_password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    return password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_session_token() -> tuple[str, str]:
    """Return (raw_token, sha256_token_hash). Only hash is stored in DB."""
    raw = secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, digest


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_csrf_token(session_token_hash: str, secret_key: str) -> str:
    nonce = secrets.token_hex(16)
    mac = hmac.new(
        secret_key.encode("utf-8"),
        f"{session_token_hash}:{nonce}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return f"{nonce}.{mac}"


def verify_csrf_token(
    csrf_token: str | None,
    cookie_csrf: str | None,
    session_token_hash: str,
    secret_key: str,
) -> bool:
    if not csrf_token or not cookie_csrf:
        return False
    if not hmac.compare_digest(csrf_token, cookie_csrf):
        return False
    parts = csrf_token.split(".", 1)
    if len(parts) != 2:
        return False
    nonce, provided_mac = parts
    expected_mac = hmac.new(
        secret_key.encode("utf-8"),
        f"{session_token_hash}:{nonce}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(provided_mac, expected_mac)


SENSITIVE_PAYLOAD_MARKERS = (
    "secretaccesskey",
    "sessiontoken",
    "authorization",
    "password",
    "privatekey",
    "clientsecret",
    "apikey",
    "x-amz-security-token",
    "bearer",
    "accesskeysecret",
)


def redact_sensitive_data(obj: Any, _depth: int = 0) -> Any:
    """Recursively scrub credentials, tokens, and secrets before persistence or response."""
    if _depth > 24:
        return "[TRUNCATED_DEPTH]"
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for k, v in obj.items():
            normalized_key = str(k).lower().replace("_", "").replace("-", "")
            if any(marker in normalized_key for marker in SENSITIVE_PAYLOAD_MARKERS):
                sanitized[str(k)] = "[REDACTED]"
            else:
                sanitized[str(k)] = redact_sensitive_data(v, _depth + 1)
        return sanitized
    if isinstance(obj, list):
        return [redact_sensitive_data(item, _depth + 1) for item in obj[:1000]]
    if isinstance(obj, str):
        if len(obj) > 16384:
            return obj[:16384] + "...[TRUNCATED]"
        return obj
    return obj


class LoginRateLimiter:
    """Thread-safe sliding window rate limiter for authentication attempts."""

    def __init__(self, max_attempts: int = 8, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def is_allowed(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            cutoff = now - self.window_seconds
            valid = [ts for ts in self._attempts[key] if ts >= cutoff]
            self._attempts[key] = valid
            if len(valid) >= self.max_attempts:
                retry_after = max(1, int(self.window_seconds - (now - valid[0])))
                return False, retry_after
            return True, 0

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._attempts[key].append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)

    def clear_all(self) -> None:
        with self._lock:
            self._attempts.clear()
