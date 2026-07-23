from django.conf import settings
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse
from django_otp.plugins.otp_email.models import EmailDevice
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from accounts.models import AuditLog, CustomUser, UploadedFile


class RoleAccessTests(TestCase):
    def setUp(self):
        self.guest = CustomUser.objects.create_user(
            username="guest_user",
            email="guest@test.local",
            password="StrongPassw0rd!123",
            role="guest",
        )

    def test_guest_is_denied_admin_dashboard(self):
        self.client.force_login(self.guest)
        session = self.client.session
        session["2fa_verified"] = True
        session.save()

        response = self.client.get(reverse("admin_dashboard"))

        # user_passes_test fails for a non-admin role and redirects away
        # rather than rendering the admin dashboard.
        self.assertEqual(response.status_code, 302)


class LoginLockoutTests(TestCase):
    def setUp(self):
        cache.clear()  # axes/ratelimit state lives in Redis, not the test DB
        self.user = CustomUser.objects.create_user(
            username="lockout_user",
            email="lockout@test.local",
            password="StrongPassw0rd!123",
            role="employee",
        )

    @override_settings(RATELIMIT_ENABLE=False)
    def test_lockout_after_axes_failure_limit(self):
        login_url = reverse("login")
        for _ in range(settings.AXES_FAILURE_LIMIT):
            self.client.post(
                login_url, {"username": "lockout_user", "password": "wrong-password"}
            )

        # Even correct credentials should now be blocked by axes (429 Too
        # Many Requests).
        response = self.client.post(
            login_url, {"username": "lockout_user", "password": "StrongPassw0rd!123"}
        )

        self.assertEqual(response.status_code, 429)


class TwoFactorEnforcementTests(TestCase):
    def setUp(self):
        self.employee = CustomUser.objects.create_user(
            username="employee_user",
            email="employee@test.local",
            password="StrongPassw0rd!123",
            role="employee",
        )

    def test_dashboard_redirects_to_two_factor_when_not_verified(self):
        self.client.force_login(self.employee)
        # No "2fa_verified" in session -- credentials alone aren't enough.

        response = self.client.get(reverse("employee_dashboard"))

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse("two_factor"))


class UploadFileTests(TestCase):
    def setUp(self):
        self.user = CustomUser.objects.create_user(
            username="uploader",
            email="uploader@test.local",
            password="StrongPassw0rd!123",
            role="employee",
        )
        self.client.force_login(self.user)

    def test_rejects_wrong_extension(self):
        f = SimpleUploadedFile("evil.exe", b"payload", content_type="application/octet-stream")

        self.client.post(reverse("upload_file"), {"file": f})

        self.assertEqual(UploadedFile.objects.count(), 0)

    def test_rejects_oversized_file(self):
        f = SimpleUploadedFile(
            "big.pdf", b"x" * (6 * 1024 * 1024), content_type="application/pdf"
        )

        self.client.post(reverse("upload_file"), {"file": f})

        self.assertEqual(UploadedFile.objects.count(), 0)


class AuditTrailTests(TestCase):
    def setUp(self):
        cache.clear()  # axes/OTP state lives in Redis, not the test DB
        self.employee = CustomUser.objects.create_user(
            username="audit_employee",
            email="audit_employee@test.local",
            password="StrongPassw0rd!123",
            role="employee",
        )

    @override_settings(RATELIMIT_ENABLE=False)
    def test_login_failure_is_recorded(self):
        self.client.post(
            reverse("login"), {"username": "audit_employee", "password": "wrong"}
        )

        log = AuditLog.objects.get(action="login_failure")
        self.assertEqual(log.user, self.employee)

    @override_settings(RATELIMIT_ENABLE=False)
    def test_login_and_2fa_flow_is_recorded(self):
        self.client.post(
            reverse("login"),
            {"username": "audit_employee", "password": "StrongPassw0rd!123"},
        )
        self.assertTrue(
            AuditLog.objects.filter(action="login_success", user=self.employee).exists()
        )

        device = EmailDevice.objects.get(user=self.employee, name="default")
        self.client.post(reverse("two_factor"), {"otp": device.token})

        self.assertTrue(
            AuditLog.objects.filter(action="2fa_success", user=self.employee).exists()
        )

    def test_view_logs_denies_non_admin(self):
        self.client.force_login(self.employee)
        session = self.client.session
        session["2fa_verified"] = True
        session.save()

        response = self.client.get(reverse("view_logs"))

        self.assertEqual(response.status_code, 302)


class ApiAuthTests(TestCase):
    def setUp(self):
        cache.clear()  # axes state lives in Redis, not the test DB
        self.client = APIClient()
        self.admin = CustomUser.objects.create_user(
            username="api_admin",
            email="api_admin@test.local",
            password="StrongPassw0rd!123",
            role="admin",
        )
        self.guest = CustomUser.objects.create_user(
            username="api_guest",
            email="api_guest@test.local",
            password="StrongPassw0rd!123",
            role="guest",
        )

    def _authenticate(self, user):
        token, _ = Token.objects.get_or_create(user=user)
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")

    def test_unauthenticated_request_is_rejected(self):
        response = self.client.get(reverse("api-me"))

        self.assertEqual(response.status_code, 401)

    def test_guest_is_denied_admin_endpoint(self):
        self._authenticate(self.guest)

        response = self.client.get(reverse("api-users-list"))

        self.assertEqual(response.status_code, 403)

    def test_admin_can_list_users(self):
        self._authenticate(self.admin)

        response = self.client.get(reverse("api-users-list"))

        self.assertEqual(response.status_code, 200)
        usernames = [row["username"] for row in response.json()]
        self.assertIn("api_admin", usernames)
        self.assertIn("api_guest", usernames)

    def test_token_obtain_works(self):
        response = self.client.post(
            reverse("api-token"),
            {"username": "api_admin", "password": "StrongPassw0rd!123"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("token", response.json())

    def test_audit_log_endpoint_filters_by_action(self):
        self._authenticate(self.admin)
        AuditLog.objects.create(user=self.admin, action="login_success")
        AuditLog.objects.create(user=self.admin, action="file_upload")

        response = self.client.get(
            reverse("api-audit-logs-list"), {"action": "login_success"}
        )

        self.assertEqual(response.status_code, 200)
        results = response.json()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["action"], "login_success")
