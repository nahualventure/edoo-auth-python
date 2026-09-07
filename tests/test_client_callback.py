"""
Tests for EdooAuthClient.handle_callback's on_login_success hook contract:
  - the hook receives `sub` as a 3rd positional arg only if it accepts one
    (backward compatibility with existing 2-arg (request, email) hooks)
  - raising LoginRejected from the hook produces a "rejected" CallbackResult
    and does NOT leave a valid token slot for the rejected identity behind
    in session state (the actual bug this test guards against — the slot
    was written before the hook ran, and was not being cleaned up on
    rejection)
"""
from unittest.mock import MagicMock, patch

import pytest

from edoo_auth.core.oidc_types import EdooAuthConfig, LoginRejected, LoginRejectedSilently, TenantClient
from edoo_auth.core.session import get_session_slot
from edoo_auth.django.client import EdooAuthClient, _call_login_success_hook, _HOOK_ACCEPTS_SUB

PRODUCT = "edoo"
TENANT_ID = "tenant-uuid-1"


class FakeSession(dict):
    modified = False

    def pop(self, key, default=None):
        return dict.pop(self, key, default)


def make_request():
    req = MagicMock()
    req.session = FakeSession(
        edoo_pkce_tenant=TENANT_ID,
        edoo_pkce_tenant_name="APDE",
    )
    return req


def make_config(on_login_success=None, on_profile_check=None):
    return EdooAuthConfig(
        product=PRODUCT,
        fa_base_url="http://fusionauth:9011",
        redirect_uri="http://edoo.test/auth/callback",
        on_get_tenant_client=lambda tenant_id: TenantClient(client_id="cid", client_secret="secret"),
        on_profile_check=on_profile_check or (lambda email, school_id: {"status": "ok"}),
        on_login_success=on_login_success,
    )


def _mock_oauth_client(sub, email):
    client = MagicMock()
    client.authorize_access_token.return_value = {
        "access_token": "access-tok",
        "refresh_token": "refresh-tok",
        "expires_in": 3600,
        "userinfo": {"sub": sub, "email": email},
    }
    return client


class TestOnLoginSuccessArity:
    def setup_method(self):
        _HOOK_ACCEPTS_SUB.clear()

    def test_two_arg_hook_called_without_sub(self):
        calls = []

        def hook(request, email):
            calls.append((request, email))

        _call_login_success_hook(hook, "req", "a@b.com", "sub-1")
        assert calls == [("req", "a@b.com")]

    def test_three_arg_hook_called_with_sub(self):
        calls = []

        def hook(request, email, sub):
            calls.append((request, email, sub))

        _call_login_success_hook(hook, "req", "a@b.com", "sub-1")
        assert calls == [("req", "a@b.com", "sub-1")]


class TestHandleCallbackRejection:
    def setup_method(self):
        _HOOK_ACCEPTS_SUB.clear()

    @patch("edoo_auth.django.client._get_oauth_client")
    def test_ok_hook_returns_ok_status(self, mock_get_client):
        mock_get_client.return_value = _mock_oauth_client(sub="soporte-sub", email="soporte@edu.gt")
        config = make_config(on_login_success=lambda request, email, sub: None)
        request = make_request()

        result = EdooAuthClient(config, request).handle_callback()

        assert result.status == "ok"
        assert result.sub == "soporte-sub"
        assert result.email == "soporte@edu.gt"

    @patch("edoo_auth.django.client._get_oauth_client")
    def test_rejected_hook_returns_rejected_status(self, mock_get_client):
        mock_get_client.return_value = _mock_oauth_client(sub="admin-sub", email="admin@edu.gt")

        def hook(request, email, sub):
            raise LoginRejected()

        config = make_config(on_login_success=hook)
        request = make_request()

        result = EdooAuthClient(config, request).handle_callback()

        assert result.status == "rejected"
        assert result.sub == "admin-sub"

    @patch("edoo_auth.django.client._get_oauth_client")
    def test_rejected_login_does_not_leave_token_slot_behind(self, mock_get_client):
        """
        The token slot is written (set_session_slot) before the hook runs.
        A rejection must not leave that real, valid token reachable via
        get_session_slot afterward — a later get_session()/
        get_active_session() call must not be able to return the token for
        the identity that was just rejected.
        """
        mock_get_client.return_value = _mock_oauth_client(sub="admin-sub", email="admin@edu.gt")

        def hook(request, email, sub):
            raise LoginRejected()

        config = make_config(on_login_success=hook)
        request = make_request()

        EdooAuthClient(config, request).handle_callback()

        leftover = get_session_slot(request, PRODUCT, TENANT_ID, "admin-sub")
        assert leftover is None, "rejected login left a valid token slot behind"

    @patch("edoo_auth.django.client._get_oauth_client")
    def test_silently_rejected_hook_returns_silent_rejected_status(self, mock_get_client):
        mock_get_client.return_value = _mock_oauth_client(sub="other-sub", email="other@edu.gt")

        def hook(request, email, sub):
            raise LoginRejectedSilently("/toolbar/")

        config = make_config(on_login_success=hook)
        request = make_request()

        result = EdooAuthClient(config, request).handle_callback()

        assert result.status == "silent_rejected"
        assert result.sub == "other-sub"
        assert result.redirect_to == "/toolbar/"

    @patch("edoo_auth.django.client._get_oauth_client")
    def test_silently_rejected_login_does_not_leave_token_slot_behind(self, mock_get_client):
        mock_get_client.return_value = _mock_oauth_client(sub="other-sub", email="other@edu.gt")

        def hook(request, email, sub):
            raise LoginRejectedSilently()

        config = make_config(on_login_success=hook)
        request = make_request()

        EdooAuthClient(config, request).handle_callback()

        leftover = get_session_slot(request, PRODUCT, TENANT_ID, "other-sub")
        assert leftover is None, "silently rejected login left a valid token slot behind"

    @patch("edoo_auth.django.client._get_oauth_client")
    def test_ok_login_does_leave_token_slot(self, mock_get_client):
        """Sanity check: the cleanup in the rejected path doesn't also eat
        the slot on a normal successful login."""
        mock_get_client.return_value = _mock_oauth_client(sub="soporte-sub", email="soporte@edu.gt")
        config = make_config(on_login_success=lambda request, email, sub: None)
        request = make_request()

        EdooAuthClient(config, request).handle_callback()

        slot = get_session_slot(request, PRODUCT, TENANT_ID, "soporte-sub")
        assert slot is not None
        assert slot.access_token == "access-tok"
