# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

"""God-mode sign-in through Keycloak (Adhar fork).

The god-mode sign-in must open the admin API to an EXISTING instance admin who
signed in to Keycloak with a verified email — and to nobody else: not a realm
user who is not an instance admin, not an unknown address (which must not get
an account), not a session whose OAuth state does not match, and not an app
session replayed as the admin cookie (upstream INFRA-1537, which the sign-in in
progress must not reopen).
"""

from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import pytest
from django.conf import settings
from django.core.cache import cache
from django.test import Client
from django.utils import timezone

from plane.authentication.provider.oauth.keycloak import KeycloakOAuthProvider
from plane.authentication.utils.login import ADMIN_OAUTH_PENDING_KEY
from plane.db.models import User
from plane.license.models import Instance, InstanceAdmin

ISSUER = "https://keycloak.example.com/realms/adhar"
DISCOVERY = {
    "authorization_endpoint": f"{ISSUER}/protocol/openid-connect/auth",
    "token_endpoint": f"{ISSUER}/protocol/openid-connect/token",
    "userinfo_endpoint": f"{ISSUER}/protocol/openid-connect/userinfo",
}
ADMIN_ME = "/api/instances/admins/me/"
FAILED = "5175"  # ADMIN_AUTHENTICATION_FAILED


def browser():
    return Client(HTTP_USER_AGENT="Mozilla/5.0")


@pytest.fixture(autouse=True)
def _clear_throttle():
    cache.delete_pattern("throttle_authentication_*")
    yield
    cache.delete_pattern("throttle_authentication_*")


@pytest.fixture
def instance(db):
    return Instance.objects.create(
        instance_name="Test Instance",
        instance_id=str(uuid4()),
        current_version="1.0.0",
        domain="http://localhost:8000",
        last_checked_at=timezone.now(),
        is_setup_done=True,
    )


def _user(email, **extra):
    user = User.objects.create(email=email, username=uuid4().hex, is_active=True, **extra)
    user.set_unusable_password()
    user.save()
    return user


@pytest.fixture
def admin(instance):
    user = _user("platform-admin@example.com")
    InstanceAdmin.objects.create(user=user, instance=instance, role=20)
    return user


class Keycloak:
    """The realm, from the API server's side: configuration, discovery, token and userinfo."""

    def __init__(self, enabled="1"):
        self.enabled = enabled
        self.userinfo = {}

    def __enter__(self):
        discovery = MagicMock(ok=True)
        discovery.json.return_value = DISCOVERY
        self._patches = [
            patch(
                "plane.authentication.provider.oauth.keycloak.get_configuration_value",
                return_value=("plane-app", "a-secret", ISSUER, "", self.enabled),
            ),
            patch("plane.authentication.provider.oauth.keycloak.requests.get", return_value=discovery),
            patch.object(
                KeycloakOAuthProvider, "get_user_token", return_value={"access_token": "t", "expires_in": 300}
            ),
            patch.object(KeycloakOAuthProvider, "get_user_response", side_effect=lambda: self.userinfo),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in reversed(self._patches):
            p.stop()


def sign_in(client, realm, email, verified=True, state=None):
    """Start the god-mode sign-in, then come back from Keycloak as `email`."""
    realm.userinfo = {"sub": "kc-" + email, "email": email, "email_verified": verified}
    start = client.get("/api/instances/admins/keycloak/")
    assert start.status_code == 302
    sent = parse_qs(urlparse(start.url).query)
    return start, client.get(
        "/api/instances/admins/keycloak/callback/",
        {"code": "a-code", "state": state if state is not None else sent.get("state", [""])[0]},
    )


def refused(response):
    return parse_qs(urlparse(response.url).query).get("error_code") == [FAILED]


@pytest.mark.contract
@pytest.mark.django_db
class TestGodModeKeycloakSignIn:
    def test_an_instance_admin_signs_in_and_reaches_the_admin_api(self, admin):
        client = browser()
        with Keycloak() as realm:
            start, back = sign_in(client, realm, admin.email)

        assert start.url.startswith(DISCOVERY["authorization_endpoint"])
        assert parse_qs(urlparse(start.url).query)["redirect_uri"] == [
            "http://testserver/api/instances/admins/keycloak/callback/"
        ]
        assert urlparse(back.url).path.endswith("/god-mode/general/"), back.url
        assert client.get(ADMIN_ME).status_code == 200
        admin.refresh_from_db()
        assert admin.last_login_medium == "keycloak"

    def test_the_sign_in_does_not_open_the_app(self, admin):
        """A god-mode session is its own: the app cookie stays signed out."""
        client = browser()
        with Keycloak() as realm:
            sign_in(client, realm, admin.email)
        app_cookie = client.cookies.get(settings.SESSION_COOKIE_NAME)
        assert app_cookie is None or not app_cookie.value

    def test_a_realm_user_who_is_not_an_instance_admin_is_refused(self, instance):
        person = _user("person@example.com")
        client = browser()
        with Keycloak() as realm:
            _, back = sign_in(client, realm, person.email)
        assert refused(back)
        assert client.get(ADMIN_ME).status_code in (401, 403)

    def test_an_unknown_address_is_refused_and_gets_no_account(self, instance):
        client = browser()
        with Keycloak() as realm:
            _, back = sign_in(client, realm, "stranger@example.com")
        assert refused(back)
        assert not User.objects.filter(email="stranger@example.com").exists()

    def test_an_unverified_email_is_refused(self, admin):
        client = browser()
        with Keycloak() as realm:
            _, back = sign_in(client, realm, admin.email, verified=False)
        assert refused(back)
        assert client.get(ADMIN_ME).status_code in (401, 403)

    @pytest.mark.parametrize("state", ["", "not-the-state"])
    def test_a_callback_whose_state_does_not_match_is_refused(self, admin, state):
        client = browser()
        with Keycloak() as realm:
            _, back = sign_in(client, realm, admin.email, state=state)
        assert refused(back)
        assert client.get(ADMIN_ME).status_code in (401, 403)

    @pytest.mark.parametrize("change", ["deactivated", "bot"])
    def test_a_deactivated_or_bot_admin_is_refused(self, admin, change):
        if change == "deactivated":
            admin.is_active = False
        else:
            admin.is_bot = True
        admin.save()
        client = browser()
        with Keycloak() as realm:
            _, back = sign_in(client, realm, admin.email)
        assert refused(back)

    def test_a_switched_off_keycloak_cannot_start_a_sign_in(self, admin):
        client = browser()
        with Keycloak(enabled="0"):
            start = client.get("/api/instances/admins/keycloak/")
        assert refused(start)


@pytest.mark.contract
@pytest.mark.django_db
class TestASignInInProgressOpensNothing:
    def test_an_instance_that_is_not_set_up_is_refused(self, admin, instance):
        # Until setup is done the god-mode first-admin form is the way in; the
        # Keycloak sign-in must not become a second one.
        client = browser()
        with Keycloak() as realm:
            realm.userinfo = {"sub": "kc-a", "email": admin.email, "email_verified": True}
            start = client.get("/api/instances/admins/keycloak/")
            state = parse_qs(urlparse(start.url).query).get("state", [""])[0]
            Instance.objects.filter(pk=instance.pk).update(is_setup_done=False)
            back = client.get("/api/instances/admins/keycloak/callback/", {"code": "a-code", "state": state})
            assert refused(back), back.url
            assert refused(client.get("/api/instances/admins/keycloak/"))
        assert client.get(ADMIN_ME).status_code == 401

    def test_the_pending_session_is_anonymous_on_the_admin_api(self, admin):
        client = browser()
        with Keycloak():
            client.get("/api/instances/admins/keycloak/")
        assert client.cookies[settings.ADMIN_SESSION_COOKIE_NAME].value
        assert client.get(ADMIN_ME).status_code in (401, 403)

    def test_a_signed_in_app_session_carrying_the_pending_mark_is_still_refused(self, admin):
        """INFRA-1537: an app session's key sent as the admin cookie must not open god-mode,
        even if that session somehow carries the mark of a sign-in in progress."""
        app = browser()
        app.force_login(admin)
        key = app.cookies[settings.SESSION_COOKIE_NAME].value
        session = app.session
        session[ADMIN_OAUTH_PENDING_KEY] = True
        session.save()

        replay = browser()
        replay.cookies[settings.ADMIN_SESSION_COOKIE_NAME] = key
        assert replay.get(ADMIN_ME).status_code in (401, 403)
