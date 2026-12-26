# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

"""God-mode sign-in through Keycloak (Adhar fork).

Upstream's god-mode sign-in is an email/password form checked against
``InstanceAdmin`` rows. An installation that signs everyone in through Keycloak
then has to keep a LOCAL account with a password just to reach /god-mode/ — a
second identity the realm knows nothing about. These two views let an instance
admin reach god-mode with the same Keycloak sign-in as everything else.

What they deliberately do NOT do:

- create an account. A Keycloak identity is mapped to an EXISTING, active,
  non-bot Plane user by its verified email, and that user must already be an
  ``InstanceAdmin``. Who is an instance admin is decided by whoever writes those
  rows (the instance setup, or another instance admin) — never by the realm at
  sign-in, so a realm user cannot make themselves an instance admin.
- explain a refusal. Every failure ends at ADMIN_AUTHENTICATION_FAILED, the same
  answer the password form gives a non-admin, and the reason is logged.

Both views live under /api/instances/ because Plane keeps the admin session in
its own cookie and picks it by path (SessionMiddleware). The OAuth state of a
sign-in in progress is held in that admin session, marked with
``ADMIN_OAUTH_PENDING_KEY`` so the middleware keeps it until the callback; see
there for why that cannot open god-mode.
"""

import logging
import uuid
from urllib.parse import urlencode, urljoin

from django.http import HttpResponseRedirect
from django.utils import timezone
from django.views import View

from plane.authentication.adapter.error import AUTHENTICATION_ERROR_CODES, AuthenticationException
from plane.authentication.provider.oauth.keycloak import ADMIN_CALLBACK_PATH, KeycloakOAuthProvider
from plane.authentication.rate_limit import throttle_auth_redirect
from plane.authentication.utils.host import base_host
from plane.authentication.utils.login import ADMIN_OAUTH_PENDING_KEY, user_login
from plane.authentication.utils.oauth_state import validate_oauth_state
from plane.db.models import User
from plane.license.models import Instance, InstanceAdmin
from plane.utils.ip_address import get_client_ip

logger = logging.getLogger("plane.authentication")


def _refused(request, reason):
    """Back to the god-mode sign-in page with the one answer every refusal gets."""
    logger.warning("god-mode Keycloak sign-in refused: %s", reason)
    exc = AuthenticationException(
        error_code=AUTHENTICATION_ERROR_CODES["ADMIN_AUTHENTICATION_FAILED"],
        error_message="ADMIN_AUTHENTICATION_FAILED",
    )
    request.session.pop(ADMIN_OAUTH_PENDING_KEY, None)
    url = urljoin(base_host(request=request, is_admin=True), "?" + urlencode(exc.get_error_dict()))
    return HttpResponseRedirect(url)


def _instance():
    instance = Instance.objects.first()
    return instance if instance is not None and instance.is_setup_done else None


class KeycloakAdminInitiateEndpoint(View):
    def get(self, request):
        if _instance() is None:
            return _refused(request, "the instance is not set up")
        try:
            state = uuid.uuid4().hex
            provider = KeycloakOAuthProvider(request=request, state=state, callback_path=ADMIN_CALLBACK_PATH)
        except AuthenticationException as exc:
            return _refused(request, f"Keycloak is not usable ({exc.error_message})")
        request.session["state"] = state
        request.session[ADMIN_OAUTH_PENDING_KEY] = True
        return HttpResponseRedirect(provider.get_auth_url())


class KeycloakAdminCallbackEndpoint(View):
    @throttle_auth_redirect(is_admin=True)
    def get(self, request):
        if not validate_oauth_state(request=request, state=request.GET.get("state")):
            return _refused(request, "the OAuth state is missing or does not match")
        code = request.GET.get("code")
        if not code:
            return _refused(request, "Keycloak returned no code")
        instance = _instance()
        if instance is None:
            return _refused(request, "the instance is not set up")

        try:
            provider = KeycloakOAuthProvider(request=request, code=code, callback_path=ADMIN_CALLBACK_PATH)
            # Exchange the code and read the userinfo; set_user_data refuses an
            # unverified email. authenticate() is NOT called: it signs up
            # unknown users, and god-mode must never create one.
            provider.set_token_data()
            provider.set_user_data()
        except AuthenticationException as exc:
            return _refused(request, f"Keycloak sign-in failed ({exc.error_message})")

        email = str(provider.user_data.get("email") or "").strip().lower()
        user = User.objects.filter(email=email).first() if email else None
        if user is None:
            return _refused(request, f"no Plane account for {email or 'an empty email'}")
        if user.is_bot or not user.is_active:
            return _refused(request, f"{email} is a bot or deactivated")
        if not InstanceAdmin.objects.filter(instance=instance, user=user).exists():
            return _refused(request, f"{email} is not an instance admin")

        user.last_active = timezone.now()
        user.last_login_time = timezone.now()
        user.last_login_ip = get_client_ip(request=request)
        user.last_login_uagent = request.META.get("HTTP_USER_AGENT")
        user.last_login_medium = "keycloak"
        user.token_updated_at = timezone.now()
        user.save()

        request.session.pop(ADMIN_OAUTH_PENDING_KEY, None)
        user_login(request=request, user=user, is_admin=True)
        return HttpResponseRedirect(urljoin(base_host(request=request, is_admin=True), "general/"))
