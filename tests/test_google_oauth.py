from urllib.parse import parse_qs, urlencode, urlparse
from unittest.mock import Mock, patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from django.urls import reverse

User = get_user_model()


@override_settings(
    GOOGLE_OAUTH_CLIENT_ID="blockshare-test-client",
    GOOGLE_OAUTH_CLIENT_SECRET="blockshare-test-secret",
)
class GoogleOAuthTests(TestCase):
    def setUp(self):
        self.client = Client()

    def _begin_sign_in(self):
        response = self.client.get(reverse("google_login"))
        self.assertEqual(response.status_code, 302)
        params = parse_qs(urlparse(response["Location"]).query)
        session_flow = self.client.session["google_oauth"]
        self.assertEqual(params["state"][0], session_flow["state"])
        self.assertEqual(params["nonce"][0], session_flow["nonce"])
        return session_flow

    def _callback(self, flow, email="new.user@example.com", **claims):
        token_response = Mock()
        token_response.json.return_value = {"id_token": "google-id-token"}
        identity_response = Mock()
        identity_response.json.return_value = {
            "aud": "blockshare-test-client",
            "iss": "https://accounts.google.com",
            "email_verified": "true",
            "email": email,
            "name": "New User",
            "sub": "google-subject",
            "nonce": flow["nonce"],
            "exp": "4102444800",
            **claims,
        }
        with (
            patch("accounts.google_oauth.requests.post", return_value=token_response),
            patch("accounts.google_oauth.requests.get", return_value=identity_response),
        ):
            query = urlencode({"state": flow["state"], "code": "authorization-code"})
            return self.client.get(f"{reverse('google_callback')}?{query}")

    def test_verified_first_sign_in_creates_user_and_custodial_wallet(self):
        flow = self._begin_sign_in()

        response = self._callback(flow)

        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
        user = User.objects.get(email="new.user@example.com")
        self.assertEqual(user.username, "new-user")
        self.assertEqual(int(self.client.session["_auth_user_id"]), user.pk)
        self.assertFalse(user.has_usable_password())
        self.assertEqual(user.profile.eth_address[:2], "0x")
        self.assertTrue(user.profile.encrypted_private_key)
        self.assertEqual(User.objects.count(), 1)

    def test_existing_user_with_verified_email_is_logged_in_without_duplicate(self):
        user = User.objects.create_user(
            username="existing", email="existing@example.com", password="old-password"
        )
        flow = self._begin_sign_in()

        response = self._callback(flow, email="EXISTING@example.com")

        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
        self.assertEqual(User.objects.count(), 1)
        user.refresh_from_db()
        self.assertTrue(user.profile.eth_address.startswith("0x"))
        self.assertEqual(int(self.client.session["_auth_user_id"]), user.pk)

    def test_wrong_audience_callback_does_not_create_account(self):
        flow = self._begin_sign_in()

        response = self._callback(flow, **{"aud": "another-client"})

        self.assertRedirects(response, reverse("login"), fetch_redirect_response=False)
        self.assertEqual(User.objects.count(), 0)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_unverified_email_is_rejected(self):
        flow = self._begin_sign_in()

        response = self._callback(flow, email_verified="false")

        self.assertRedirects(response, reverse("login"), fetch_redirect_response=False)
        self.assertEqual(User.objects.count(), 0)

    def test_callback_requires_the_original_state(self):
        flow = self._begin_sign_in()

        response = self.client.get(
            f"{reverse('google_callback')}?{urlencode({'state': 'wrong-state', 'code': 'code'})}"
        )

        self.assertRedirects(response, reverse("login"), fetch_redirect_response=False)
        self.assertEqual(User.objects.count(), 0)

    def test_google_buttons_are_shown_when_oauth_is_configured(self):
        login_page = self.client.get(reverse("login"))
        register_page = self.client.get(reverse("register"))

        self.assertContains(login_page, "Continue with Google")
        self.assertContains(register_page, "Continue with Google")

    @override_settings(GOOGLE_OAUTH_CLIENT_ID="", GOOGLE_OAUTH_CLIENT_SECRET="")
    def test_google_buttons_are_hidden_when_oauth_is_disabled(self):
        login_page = self.client.get(reverse("login"))
        register_page = self.client.get(reverse("register"))

        self.assertEqual(login_page.status_code, 200)
        self.assertEqual(register_page.status_code, 200)
        self.assertNotContains(login_page, "Continue with Google")
        self.assertNotContains(register_page, "Continue with Google")
