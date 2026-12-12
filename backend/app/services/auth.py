"""Cryptographic session/bearer token utilities for verified API authentication."""

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from backend.app.config.settings import get_settings


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def issue_access_token(
    user_id: str,
    *,
    ttl_seconds: int = 3600,
    secret: str | None = None,
) -> str:
    """Issue an HMAC-SHA256 signed bearer token bound to a canonical user ID."""
    if not user_id or not user_id.strip():
        raise ValueError("user_id must be non-empty.")
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive.")

    signing_secret = (secret if secret is not None else get_settings().session_secret).encode(
        "utf-8"
    )
    payload: dict[str, Any] = {"sub": user_id, "exp": int(time.time()) + int(ttl_seconds)}
    payload_b64 = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    sig = hmac.new(signing_secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_access_token(token: str, *, secret: str | None = None) -> str:
    """Verify an HMAC-SHA256 signed bearer token and return its canonical user_id."""
    if not token or token.count(".") != 1:
        raise ValueError("Malformed access token.")

    payload_b64, sig_b64 = token.split(".", 1)
    signing_secret = (secret if secret is not None else get_settings().session_secret).encode(
        "utf-8"
    )
    expected_sig = hmac.new(signing_secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise ValueError("Malformed token signature encoding.") from exc

    if not hmac.compare_digest(actual_sig, expected_sig):
        raise ValueError("Invalid token signature.")

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Malformed token payload.") from exc

    if not isinstance(payload, dict):
        raise ValueError("Malformed token claims.")
    sub = payload.get("sub")
    exp = payload.get("exp")
    if not isinstance(sub, str) or not sub:
        raise ValueError("Token missing valid subject.")
    if not isinstance(exp, int) or isinstance(exp, bool) or exp <= int(time.time()):
        raise ValueError("Token is expired or invalid.")
    return sub
