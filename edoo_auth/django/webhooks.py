from __future__ import annotations
"""
Django view factory for receiving FusionAuth webhooks.

Follows the ecosystem FRD pattern: ONE endpoint per action, each backed by
its own FA webhook registration (e.g. `user.update` → `.../user-update`).
Products own the event semantics; the library owns transport and security:
signature verification (JWKS, no shared secrets), body parsing, and the
response contract (200 handled/ignored, 403 bad signature, 400 malformed).

Usage (product side):

    # urls.py
    from edoo_auth.django.webhooks import fa_webhook_view
    from myapp.fa_events import handle_user_update

    urlpatterns = [
        path('fa/webhooks/user-update', fa_webhook_view('user.update', handle_user_update)),
    ]

    # myapp/fa_events.py
    def handle_user_update(event):     # event = FA's event object
        ...

Requires EDOO_AUTH['FA_BASE_URL'] in Django settings (already present for
products using FusionAuthJWTAuthentication).
"""
import hashlib
import json

from django.conf import settings
from django.core.cache import cache
from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from edoo_auth.core.webhooks import (
    SIGNATURE_HEADER,
    InvalidWebhookSignature,
    verify_webhook_signature,
)

# The replay window: an authenticated (body, signature) pair is accepted only
# this long after the event's createInstant. Covers FA's delivery + a few
# retries while keeping a captured webhook replayable for at most this long.
_DEFAULT_MAX_AGE_SECONDS = 300


def fa_webhook_view(event_type, handler):
    """
    Builds a webhook endpoint for a single FA event type. Verifies FA's
    signature, then calls `handler(event)` when the event matches; any other
    event type is acknowledged with 200 and ignored (the FA webhook for this
    endpoint should only subscribe to `event_type` anyway). The handler runs
    synchronously; configure the FA webhook fire-and-forget.

    Replay protection: the signature alone proves FA produced the body once, not
    recently, so a captured request replays forever. Two bounds close that:
    (1) freshness — the signed `createInstant` must be within `max_age_seconds`
    (`EDOO_AUTH['WEBHOOK_MAX_AGE_SECONDS']`, default 300); (2) a short-lived cache
    entry keyed on the signed event id collapses FA's at-least-once retries and
    parallel re-deliveries to a single handler run. Freshness is the hard bound
    (cross-process); configure a SHARED cache (e.g. Redis) for the dedup to hold
    across workers — with LocMemCache it is per-process best-effort.
    """

    @csrf_exempt
    @require_POST
    def view(request):
        cfg = settings.EDOO_AUTH
        jwks_uri = cfg["FA_BASE_URL"].rstrip("/") + "/.well-known/jwks.json"
        max_age = cfg.get("WEBHOOK_MAX_AGE_SECONDS", _DEFAULT_MAX_AGE_SECONDS)
        signature_jwt = request.headers.get(SIGNATURE_HEADER)

        try:
            verify_webhook_signature(
                request.body,
                signature_jwt,
                jwks_uri=jwks_uri,
                max_age_seconds=max_age,
                allow_insecure_jwks=cfg.get("ALLOW_INSECURE_JWKS", False),
            )
        except InvalidWebhookSignature:
            return HttpResponse(status=403)

        try:
            event = json.loads(request.body)["event"]
            incoming_type = event["type"]
        except (ValueError, KeyError, TypeError):
            return HttpResponse(status=400)

        # Dedup within the freshness window. Keyed on the signed event id (falls
        # back to the signature) so it can't be forged. `cache.add` is atomic:
        # the first delivery claims the key, later ones are acked without re-running.
        replay_key = "edoo-fa-webhook:" + (
            event.get("id")
            or hashlib.sha256((signature_jwt or "").encode()).hexdigest()
        )
        if not cache.add(replay_key, 1, max_age):
            return HttpResponse(status=200)

        try:
            if incoming_type == event_type:
                handler(event)
        except Exception:
            # A genuinely failed delivery must stay retryable — clear the mark so
            # FA's retry isn't swallowed as a duplicate.
            cache.delete(replay_key)
            raise
        return HttpResponse(status=200)

    return view
