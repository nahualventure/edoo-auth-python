from __future__ import annotations
"""
FusionAuth webhook signature verification (FA >= 1.48).

FA signs every webhook request with a key from Key Master and sends the
signature in the `X-FusionAuth-Signature-JWT` header: a JWT whose payload
carries `request_body_sha256` — the base64-encoded SHA-256 of the RAW request
body. Verification (per FA docs):

  1. Verify the JWT's signature against FA's JWKS endpoint (the JWT `kid`
     header selects the key, so rotation needs no receiver changes).
  2. SHA-256 the raw body bytes exactly as received — before any parsing.
  3. Constant-time compare against the claim.

Products call `verify_webhook_signature()` from their webhook endpoint and
treat `InvalidWebhookSignature` as an authentication failure (reject with 401).
"""
import base64
import hashlib
import hmac
import json
import time

import jwt

from edoo_auth.core.jwks import _get_jwks_client

# Asymmetric algorithms only — the whole point is JWKS, no shared secrets.
_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"]

SIGNATURE_HEADER = "X-FusionAuth-Signature-JWT"

# Tolerate a minute of clock drift / future-dating between FA and the receiver.
_CLOCK_SKEW_MS = 60_000


class InvalidWebhookSignature(Exception):
    """The webhook request could not be authenticated as coming from FA."""


def _assert_event_fresh(raw_body: bytes, *, max_age_seconds: int, now_ms: int | None = None) -> None:
    """Reject a replayed webhook.

    The signature only proves FA produced THIS body once — it carries no exp/iat
    — so without a freshness bound a captured (body, signature) pair replays
    forever. The event's `createInstant` lives inside the signed body, so it
    cannot be altered without breaking the hash check above; bounding it is what
    turns "valid once" into "valid once, recently".
    """
    try:
        event = json.loads(raw_body)["event"]
        create_instant = int(event["createInstant"])
    except (ValueError, KeyError, TypeError) as e:
        raise InvalidWebhookSignature(
            "Cannot establish webhook freshness: event has no usable createInstant"
        ) from e

    now = now_ms if now_ms is not None else int(time.time() * 1000)
    age_ms = now - create_instant
    if age_ms > max_age_seconds * 1000:
        raise InvalidWebhookSignature("Webhook event is stale (possible replay)")
    if age_ms < -_CLOCK_SKEW_MS:
        raise InvalidWebhookSignature("Webhook event is dated in the future")


def verify_webhook_signature(
    raw_body: bytes,
    signature_jwt: str | None,
    *,
    jwks_uri: str,
    max_age_seconds: int | None = None,
    allow_insecure_jwks: bool = False,
    now_ms: int | None = None,
) -> dict:
    """
    Verifies a FusionAuth webhook request. Returns the signature JWT claims on
    success, raises InvalidWebhookSignature otherwise.

    `raw_body` MUST be the unmodified request body bytes — the hash is over
    the exact bytes FA sent, not re-serialized JSON.

    When `max_age_seconds` is given, the event's `createInstant` must be within
    that window — the replay bound. Pass it from the receiver (the Django view
    does); `None` keeps the old behaviour for callers that dedup another way.
    """
    if not signature_jwt:
        raise InvalidWebhookSignature("Missing {} header".format(SIGNATURE_HEADER))

    try:
        signing_key = _get_jwks_client(
            jwks_uri, allow_insecure=allow_insecure_jwks
        ).get_signing_key_from_jwt(signature_jwt)
    except jwt.PyJWTError as e:
        # PyJWKClientError covers key lookup; a malformed header (e.g. "not-a-jwt")
        # makes get_signing_key_from_jwt raise jwt.DecodeError, both are PyJWTError.
        raise InvalidWebhookSignature(f"JWKS key lookup failed: {e}") from e

    try:
        claims = jwt.decode(
            signature_jwt,
            signing_key.key,
            algorithms=_ALGORITHMS,
            # The signature JWT is not an access token: no aud/iss/exp claims.
            options={"verify_aud": False},
        )
    except jwt.PyJWTError as e:
        raise InvalidWebhookSignature(f"Invalid signature JWT: {e}") from e

    expected = claims.get("request_body_sha256")
    if not expected:
        raise InvalidWebhookSignature("Signature JWT has no request_body_sha256 claim")

    actual = base64.b64encode(hashlib.sha256(raw_body).digest()).decode("ascii")
    if not hmac.compare_digest(expected, actual):
        raise InvalidWebhookSignature("Request body hash mismatch")

    # Freshness is checked only after the body is proven authentic — createInstant
    # is trustworthy precisely because it is inside the hash just verified.
    if max_age_seconds is not None:
        _assert_event_fresh(raw_body, max_age_seconds=max_age_seconds, now_ms=now_ms)

    return claims
