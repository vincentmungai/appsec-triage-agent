from __future__ import annotations

import os
from urllib.parse import urlparse

DEFAULT_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "demo-api", "::1"}


def ensure_allowed_target(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid target URL: {base_url}")

    env_hosts = os.getenv("ALLOWED_HOSTS", "")
    allowed = (
        {h.strip().lower() for h in env_hosts.split(",") if h.strip()}
        if env_hosts.strip()
        else DEFAULT_ALLOWED_HOSTS
    )
    host = parsed.hostname.lower()
    if host not in allowed:
        raise ValueError(
            f"Refusing non-allowlisted host '{host}'. Allowed hosts: {sorted(allowed)}"
        )
    return base_url.rstrip("/")


def ensure_allowed_path(path: str) -> str:
    if not path or not path.startswith("/") or path.startswith("//") or "://" in path or "\\" in path:
        raise ValueError(
            f"Refusing invalid or non-relative alert path '{path}' (must start with a single '/' and contain no scheme or authority)"
        )
    return path
