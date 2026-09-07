from __future__ import annotations
from dataclasses import dataclass
from typing import Callable


@dataclass
class SessionSlot:
    access_token: str
    refresh_token: str
    expires_at: int                 # Unix ms
    user_id: str
    tenant_id: str
    tenant_name: str
    email: str


@dataclass(frozen=True)
class TenantClient:
    client_id: str
    client_secret: str


@dataclass(frozen=True)
class CallbackResult:
    status: str                     # 'ok' | 'not_found' | 'blocked' | 'rejected' | 'silent_rejected'
    email: str | None = None
    sub: str | None = None
    redirect_to: str | None = None  # only set when status == 'silent_rejected'


class LoginRejected(Exception):
    """
    Raise from an `on_login_success` hook to refuse a completed OIDC
    login — e.g. the authenticated identity doesn't match what the caller
    expected (a verified silent-login mismatch). `handle_callback` catches
    this, does NOT call django_login, and returns
    `CallbackResult(status="rejected", ...)` instead of "ok". The view
    redirects this to a real, visible `/auth/login/?prompt=login` screen —
    use this when the caller genuinely wants a fresh login attempt.
    """


class LoginRejectedSilently(Exception):
    """
    Like `LoginRejected`, but for callers that don't want a visible
    re-login screen at all — e.g. a background prompt=none probe used to
    verify FA's current session identity, where a mismatch just means
    "not this one," not "please log in again." `handle_callback` catches
    this, does NOT call django_login, and returns
    `CallbackResult(status="silent_rejected", redirect_to=...)`; the view
    redirects straight to `redirect_to` (or the ordinary success URL if
    none given) instead of `/auth/login/?prompt=login`.
    """

    def __init__(self, redirect_to: str | None = None):
        super().__init__()
        self.redirect_to = redirect_to


@dataclass
class EdooAuthConfig:
    product: str
    fa_base_url: str
    redirect_uri: str
    on_get_tenant_client: Callable[[str], TenantClient]
    on_profile_check: Callable[[str, str], dict]    # email, school_id → {status}
    on_login_success: Callable | None = None        # (request, email) → None, or (request, email, sub) → None — called after successful OIDC callback; raise LoginRejected to refuse. Called with `sub` as a 3rd positional arg only if the hook accepts it (introspected), so existing 2-arg hooks keep working unchanged.
    on_session_resumed: Callable | None = None      # (request, email) → None — called each request when token slot is valid but Django session has no authenticated user
    on_callback_error: Callable | None = None       # (request, error) → str | None — called before the default `/?error=...` redirect on any OIDC error param (e.g. login_required from a failed prompt=none); return a redirect URL to use instead, or None to fall through to the default
    fa_public_url: str | None = None                # browser-facing authorize URL, defaults to fa_base_url
    token_refresh_threshold_seconds: int = 120
    session_max_age: int = 60 * 60 * 24 * 30       # 30 days
    login_redirect_url: str = '/dashboard'
    default_tenant_id: str = ''
