from __future__ import annotations
import time
from urllib.parse import urlsplit

import jwt
from jwt import PyJWKClient, PyJWKClientError

_jwks_clients: dict[str, tuple[PyJWKClient, float]] = {}
_CACHE_TTL = 300  # seconds

# Loopback is always allowed over plaintext — it can't be MITM'd and is how
# local dev runs. Any other host over http must be opted into explicitly.
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class InsecureJwksUri(ValueError):
    """JWKS would be fetched over plaintext from a non-loopback host, where a
    MITM could substitute the signing keys and forge tokens and webhooks."""


def _assert_secure_jwks_uri(jwks_uri: str, *, allow_insecure: bool) -> None:
    """The JWKS endpoint is the trust anchor for EVERY token and webhook: if it
    is fetched over http from a host an attacker can sit between, they can swap
    the keys and sign anything. Require https, except for loopback (local dev) or
    an explicit opt-in for a trusted in-cluster plaintext endpoint."""
    parts = urlsplit(jwks_uri)
    if parts.scheme == "https":
        return
    host = (parts.hostname or "").lower()
    if host in _LOOPBACK_HOSTS or allow_insecure:
        return
    raise InsecureJwksUri(
        f"Refusing to fetch JWKS over {parts.scheme or 'no-scheme'!r} from "
        f"non-loopback host {host or '?'!r}: a MITM could substitute the signing "
        "keys and forge tokens and webhooks. Use https://, or set "
        "EDOO_AUTH['ALLOW_INSECURE_JWKS']=True only for a trusted in-cluster "
        "plaintext endpoint (never over the public internet)."
    )


def _get_jwks_client(jwks_uri: str, *, allow_insecure: bool = False) -> PyJWKClient:
    _assert_secure_jwks_uri(jwks_uri, allow_insecure=allow_insecure)
    cached = _jwks_clients.get(jwks_uri)
    if cached and time.time() - cached[1] < _CACHE_TTL:
        return cached[0]
    client = PyJWKClient(jwks_uri)
    _jwks_clients[jwks_uri] = (client, time.time())
    return client


def verify_token(
    token: str,
    *,
    jwks_uri: str,
    audience: str | list[str],
    issuer: str,
    algorithms: list[str] | None = None,
    allow_insecure_jwks: bool = False,
) -> dict:
    """
    Verify a FA-issued JWT against the JWKS endpoint.
    Returns the decoded claims dict on success, raises jwt.PyJWTError on failure.
    """
    client = _get_jwks_client(jwks_uri, allow_insecure=allow_insecure_jwks)
    try:
        signing_key = client.get_signing_key_from_jwt(token)
    except PyJWKClientError as e:
        raise jwt.InvalidTokenError(f"JWKS key fetch failed: {e}") from e

    return jwt.decode(
        token,
        signing_key.key,
        algorithms=algorithms or ["RS256"],
        audience=audience,
        issuer=issuer,
    )
