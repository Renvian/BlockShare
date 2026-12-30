"""Google OpenID Connect identity verification and account provisioning."""
import secrets
import time

import requests
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.utils.text import slugify

from .wallet import ensure_wallet

GOOGLE_AUTHORIZATION_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_TOKEN_INFO_URL = "https://oauth2.googleapis.com/tokeninfo"


class GoogleOAuthError(Exception):
    """A safe, user-presentable Google sign-in failure."""


def google_oauth_enabled() -> bool:
    return bool(settings.GOOGLE_OAUTH_CLIENT_ID and settings.GOOGLE_OAUTH_CLIENT_SECRET)


def exchange_code_for_identity(code: str, redirect_uri: str, nonce: str) -> dict:
    """Exchange an authorization code and verify its Google-issued ID token."""
    try:
        token_response = requests.post(
            GOOGLE_TOKEN_URL,
            data={
                "code": code,
                "client_id": settings.GOOGLE_OAUTH_CLIENT_ID,
                "client_secret": settings.GOOGLE_OAUTH_CLIENT_SECRET,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
            timeout=10,
        )
        token_response.raise_for_status()
        token_data = token_response.json()
        if not isinstance(token_data, dict):
            raise GoogleOAuthError("Google did not return an ID token. Please try again.")
        id_token = token_data.get("id_token")
        if not id_token:
            raise GoogleOAuthError("Google did not return an ID token. Please try again.")

        identity_response = requests.get(
            GOOGLE_TOKEN_INFO_URL, params={"id_token": id_token}, timeout=10
        )
        identity_response.raise_for_status()
        claims = identity_response.json()
        if not isinstance(claims, dict):
            raise GoogleOAuthError("Google sign-in could not be verified. Please try again.")
    except GoogleOAuthError:
        raise
    except (requests.RequestException, ValueError) as exc:
        raise GoogleOAuthError("Google sign-in could not be verified. Please try again.") from exc

    try:
        expires_at = int(claims.get("exp", "0"))
    except (TypeError, ValueError):
        expires_at = 0

    if (
        claims.get("aud") != settings.GOOGLE_OAUTH_CLIENT_ID
        or claims.get("iss") not in ("accounts.google.com", "https://accounts.google.com")
        or claims.get("email_verified") not in (True, "true")
        or not isinstance(claims.get("email"), str)
        or not claims["email"].strip()
        or not claims.get("sub")
        or claims.get("nonce") != nonce
        or expires_at <= int(time.time())
    ):
        raise GoogleOAuthError("Google sign-in could not be verified. Please try again.")

    return claims


def find_or_create_google_user(email: str, display_name: str = ""):
    """Return a user matched by verified email, ensuring its custodial wallet exists."""
    User = get_user_model()
    normalized_email = email.strip().lower()
    matches = User.objects.filter(email__iexact=normalized_email)
    if matches.count() > 1:
        raise GoogleOAuthError(
            "This email is linked to multiple BlockShare accounts. Please contact support."
        )
    existing_user = matches.first()
    if existing_user:
        return existing_user, ensure_wallet(existing_user), False

    base = slugify(display_name)[:140] or "user"
    username = base
    if User.objects.filter(username=username).exists():
        username = f"{username[:140]}_{secrets.token_hex(4)}"

    try:
        with transaction.atomic():
            user = User.objects.create_user(
                username=username, email=normalized_email, password=None
            )
            profile = ensure_wallet(user)
    except IntegrityError:
        # A concurrent sign-in can create the same email between the lookup and insert.
        matches = User.objects.filter(email__iexact=normalized_email)
        if matches.count() > 1:
            raise GoogleOAuthError(
                "This email is linked to multiple BlockShare accounts. Please contact support."
            )
        user = matches.first()
        if user:
            return user, ensure_wallet(user), False
        raise

    return user, profile, True
