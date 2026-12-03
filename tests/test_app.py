"""Regression tests for authentication and device-registry security."""
import os
import re
import tempfile
import unittest

_TEST_DB = tempfile.NamedTemporaryFile(prefix="pune-registry-test-", suffix=".db", delete=False)
_TEST_DB.close()
os.environ["DATABASE_URL"] = "sqlite:///" + _TEST_DB.name
os.environ["SECRET_KEY"] = "test-only-secret-key"
os.environ.pop("RENDER", None)

from device_registry.app import (  # noqa: E402
    app,
    db,
    AdminSetting,
    User,
    Device,
    is_valid_imei,
    safe_return_url,
    make_login_attempt_key,
    record_failed_attempt,
    is_ip_rate_limited,
    reset_attempts,
)

app.config.update(TESTING=True)


class DeviceRegistryTests(unittest.TestCase):
    def setUp(self):
        with app.app_context():
            db.drop_all()
            db.create_all()
            first = User(
                full_name="Registry Owner",
                email="owner@example.test",
                phone="+911234567890",
                is_profile_completed=True,
            )
            second = User(
                full_name="Other User",
                email="other@example.test",
                phone="+919876543210",
                is_profile_completed=True,
            )
            admin = AdminSetting(username="admin", password_hash="unused-test-hash")
            db.session.add_all([admin, first, second])
            db.session.commit()
            self.owner_id = first.id
            self.other_id = second.id
            device = Device(
                imei="490154203237518",
                brand="Test",
                model="Phone",
                status="NOT_FOR_SALE",
                user_id=first.id,
            )
            db.session.add(device)
            db.session.commit()
            self.device_id = device.id
        self.client = app.test_client()

    def tearDown(self):
        with app.app_context():
            db.session.remove()
            db.drop_all()

    def token(self, response):
        match = re.search(
            rb'name="_csrf_token" value="([^"]+)"',
            response.data,
        )
        self.assertIsNotNone(match, "Rendered form must include a CSRF token")
        return match.group(1).decode("ascii")

    def sign_in_as(self, user_id):
        with self.client.session_transaction() as session:
            session["user_id"] = user_id

    def test_imei_accepts_any_exactly_15_numeric_digits(self):
        self.assertTrue(is_valid_imei("490154203237518"))
        self.assertTrue(is_valid_imei("123456789012345"))  # no Luhn requirement in prototype
        self.assertFalse(is_valid_imei("12345678901234"))
        self.assertFalse(is_valid_imei("123456789012345x"))
        self.assertFalse(is_valid_imei("12345 6789012345"))
        self.assertFalse(is_valid_imei("１２３４５６７８９０１２３４５"))

    def test_health_endpoint_checks_database(self):
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, {"status": "ok"})

    def test_state_changing_request_requires_csrf(self):
        response = self.client.post("/logout")
        self.assertEqual(response.status_code, 400)

        page = self.client.get("/admin/login")
        token = self.token(page)
        response = self.client.post("/logout", data={"_csrf_token": token})
        self.assertEqual(response.status_code, 302)

    def test_logout_is_not_available_as_get(self):
        response = self.client.get("/logout")
        self.assertEqual(response.status_code, 405)

    def test_device_registration_validates_imei(self):
        self.sign_in_as(self.owner_id)
        page = self.client.get("/")
        token = self.token(page)

        invalid = self.client.post(
            "/register-device",
            data={
                "_csrf_token": token,
                "brand": "Example",
                "model": "Invalid IMEI",
                "imei": "12345678901234",
                "status": "NOT_FOR_SALE",
            },
        )
        self.assertEqual(invalid.status_code, 302)

        valid = self.client.post(
            "/register-device",
            data={
                "_csrf_token": token,
                "brand": "Example",
                "model": "Valid IMEI",
                "imei": "356938035643809",
                "status": "NOT_FOR_SALE",
            },
        )
        self.assertEqual(valid.status_code, 302)
        with app.app_context():
            self.assertIsNotNone(Device.query.filter_by(imei="356938035643809").first())

    def test_user_cannot_change_another_users_device(self):
        self.sign_in_as(self.other_id)
        page = self.client.get("/")
        token = self.token(page)
        response = self.client.post(
            f"/update-status/{self.device_id}",
            data={"_csrf_token": token, "status": "FOR_SALE"},
        )
        self.assertEqual(response.status_code, 403)
        with app.app_context():
            device = db.session.get(Device, self.device_id)
            self.assertEqual(device.status, "NOT_FOR_SALE")

    def test_safe_return_url_rejects_external_referrer(self):
        with app.test_request_context(
            "/",
            headers={"Referer": "https://attacker.example/steal-session"},
        ):
            self.assertEqual(safe_return_url(), "/")


    def test_user_can_see_and_delete_only_their_own_complaint(self):
        self.sign_in_as(self.owner_id)
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b">Delete</button>", page.data)
        self.assertIn(b"btn-delete-device", page.data)
        token = self.token(page)

        with app.app_context():
            extra = Device(
                imei="356938035643809",
                brand="Test",
                model="Other Phone",
                status="FOR_SALE",
                user_id=self.other_id,
            )
            db.session.add(extra)
            db.session.commit()
            extra_id = extra.id

        response = self.client.post(
            f"/delete-device/{self.device_id}",
            data={"_csrf_token": token},
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            self.assertIsNone(db.session.get(Device, self.device_id))
            self.assertIsNotNone(db.session.get(Device, extra_id))

    def test_user_cannot_delete_another_users_complaint(self):
        self.sign_in_as(self.other_id)
        page = self.client.get("/")
        token = self.token(page)
        response = self.client.post(
            f"/delete-device/{self.device_id}",
            data={"_csrf_token": token},
        )
        self.assertEqual(response.status_code, 403)
        with app.app_context():
            self.assertIsNotNone(db.session.get(Device, self.device_id))

    def test_admin_can_see_and_delete_one_selected_complaint(self):
        with self.client.session_transaction() as session:
            session["admin_authenticated"] = True

        page = self.client.get("/admin")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b">Delete</button>", page.data)
        self.assertIn(b"btn-delete-device", page.data)
        token = self.token(page)

        with app.app_context():
            extra = Device(
                imei="356938035643809",
                brand="Test",
                model="Other Phone",
                status="FOR_SALE",
                user_id=self.other_id,
            )
            db.session.add(extra)
            db.session.commit()
            extra_id = extra.id

        response = self.client.post(
            f"/delete-device/{self.device_id}",
            data={"_csrf_token": token},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/admin")
        with app.app_context():
            self.assertIsNone(db.session.get(Device, self.device_id))
            self.assertIsNotNone(db.session.get(Device, extra_id))

    def test_delete_complaint_requires_csrf(self):
        self.sign_in_as(self.owner_id)
        response = self.client.post(f"/delete-device/{self.device_id}")
        self.assertEqual(response.status_code, 400)
        with app.app_context():
            self.assertIsNotNone(db.session.get(Device, self.device_id))




    def test_public_imei_lookup_does_not_expose_owner_contact_details(self):
        response = self.client.get("/?search_imei=490154203237518")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SafeDevice community registry", response.data)
        self.assertNotIn(b"Registry Owner", response.data)
        self.assertNotIn(b"owner@example.test", response.data)
        self.assertNotIn(b"+911234567890", response.data)

    def test_search_does_not_strip_invalid_characters_into_a_valid_imei(self):
        response = self.client.get("/?search_imei=490154203237518x")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"exactly 15 numeric digits", response.data)
        self.assertNotIn(b"Reported Lost / Stolen", response.data)

    def test_profile_rejects_unverified_email_change(self):
        self.sign_in_as(self.owner_id)
        page = self.client.get("/profile")
        token = self.token(page)
        response = self.client.post(
            "/profile",
            data={
                "_csrf_token": token,
                "full_name": "Registry Owner",
                "email": "different@example.test",
                "phone": "+911234567890",
            },
        )
        self.assertEqual(response.status_code, 400)
        with app.app_context():
            owner = db.session.get(User, self.owner_id)
            self.assertEqual(owner.email, "owner@example.test")

    def test_admin_dashboard_uses_human_readable_live_counts(self):
        with self.client.session_transaction() as session:
            session["admin_authenticated"] = True
        response = self.client.get("/admin")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"REGISTERED EMAIL ACCOUNTS", response.data)
        self.assertIn(b"STOLEN / LOST PHONE REPORTS", response.data)
        self.assertIn(b"NON-STOLEN PHONE REPORTS", response.data)
        self.assertIn(b"LOCKED / NOT FOR SALE", response.data)

    def test_admin_lockout_is_database_backed_and_scoped_to_identity(self):
        with app.app_context():
            first_key = make_login_attempt_key("192.0.2.10")
            same_ip_key = make_login_attempt_key("192.0.2.10")
            other_ip_key = make_login_attempt_key("192.0.2.11")
            self.assertNotEqual(first_key, "192.0.2.10")
            self.assertEqual(first_key, same_ip_key)

            for _ in range(5):
                record_failed_attempt(first_key)

            db.session.remove()  # Simulate a fresh request / worker process.
            self.assertTrue(is_ip_rate_limited(same_ip_key)[0])
            self.assertFalse(is_ip_rate_limited(other_ip_key)[0])

            reset_attempts(first_key)
            self.assertFalse(is_ip_rate_limited(first_key)[0])


if __name__ == "__main__":
    unittest.main()
