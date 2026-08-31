from __future__ import annotations

import os
from typing import Any

from fastapi import Body, FastAPI, Header, HTTPException

TOKENS: dict[str, dict[str, str]] = {
    "demo-token-alice": {"user_id": "alice", "role": "user"},
    "demo-token-bob": {"user_id": "bob", "role": "user"},
    "demo-token-admin": {"user_id": "admin", "role": "admin"},
}

INVOICES: dict[str, dict[str, Any]] = {
    "inv-alice-1": {"id": "inv-alice-1", "owner": "alice", "amount": 1200.0, "status": "paid"},
    "inv-bob-1": {"id": "inv-bob-1", "owner": "bob", "amount": 4850.0, "status": "pending"},
}

SAFE_PROFILE_FIELDS = {"display_name", "timezone"}


def _resolve_user(authorization: str | None) -> dict[str, str] | None:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    return TOKENS.get(token)


def create_demo_app(mode: str | None = None) -> FastAPI:
    app_mode = (mode or os.getenv("APP_MODE", "vulnerable")).lower()
    app = FastAPI(title="appsec-demo-api", version="1.0.0")
    app.state.mode = app_mode

    profiles: dict[str, dict[str, Any]] = {
        "alice": {"user_id": "alice", "display_name": "Alice", "role": "user"},
        "bob": {"user_id": "bob", "display_name": "Bob", "role": "user"},
        "admin": {"user_id": "admin", "display_name": "Admin", "role": "admin"},
    }

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": app_mode}

    @app.get("/api/invoices/{invoice_id}")
    def get_invoice(
        invoice_id: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _resolve_user(authorization)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required")

        invoice = INVOICES.get(invoice_id)
        if not invoice:
            raise HTTPException(status_code=404, detail="Invoice not found")

        if app_mode == "patched" and invoice["owner"] != user["user_id"] and user["role"] != "admin":
            raise HTTPException(status_code=403, detail="Forbidden")

        return invoice

    @app.get("/api/admin/audit-summary")
    def admin_audit_summary(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if app_mode == "patched":
            user = _resolve_user(authorization)
            if not user:
                raise HTTPException(status_code=401, detail="Authentication required")
            if user["role"] != "admin":
                raise HTTPException(status_code=403, detail="Admin role required")

        return {"total_invoices": len(INVOICES), "mode": app_mode}

    @app.get("/api/admin/users")
    def admin_list_users(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _resolve_user(authorization)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required")
        if app_mode == "patched" and user["role"] != "admin":
            raise HTTPException(status_code=403, detail="Admin role required")

        return {"users": list(profiles.values())}

    @app.patch("/api/users/me")
    def update_own_profile(
        payload: dict[str, Any] = Body(default_factory=dict),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        user = _resolve_user(authorization)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required")

        profile = profiles[user["user_id"]]
        if app_mode == "patched":
            disallowed = set(payload.keys()) - SAFE_PROFILE_FIELDS
            if disallowed:
                raise HTTPException(
                    status_code=403,
                    detail=f"Modification of privileged field(s) forbidden: {sorted(disallowed)}",
                )
            for key in SAFE_PROFILE_FIELDS & payload.keys():
                profile[key] = payload[key]
        else:
            profile.update(payload)

        return dict(profile)

    @app.get("/api/settings/billing")
    def billing_settings(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        # Always properly protected; used to verify false-positive elimination.
        user = _resolve_user(authorization)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required")
        if user["role"] != "admin":
            raise HTTPException(status_code=403, detail="Admin role required")
        return {"billing_plan": "enterprise"}

    return app


app = create_demo_app()
