from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import CustomUser, UploadedFile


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
