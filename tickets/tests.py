import os
import runpy
from pathlib import Path
from unittest.mock import patch
from django.contrib.auth import get_user_model
from django.test import Client, TestCase, tag
from django.urls import reverse
from .models import Comment, Ticket


class AccessControlTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        User = get_user_model()
        cls.alice = User.objects.create_user(username="alice")
        cls.bob = User.objects.create_user(username="bob")
        cls.admin = User.objects.create_user(username="admin", is_staff=True)
        cls.ticket = Ticket.objects.create(owner=cls.alice, title="Alice private", description="Private content")
        cls.other = Ticket.objects.create(owner=cls.bob, title="Bob private", description="Other content")

    def login(self, user):
        self.client.force_login(user)

    def test_anonymous_protected_pages_redirect(self):
        for name, args in [("ticket_list", []), ("ticket_create", []),
                           ("ticket_detail", [self.ticket.pk]), ("admin_overview", [])]:
            with self.subTest(name=name):
                response = self.client.get(reverse(name, args=args))
                self.assertEqual(response.status_code, 302)
                self.assertTrue(response.url.startswith("/login/"))

    def test_users_list_only_their_tickets(self):
        self.login(self.alice)
        response = self.client.get(reverse("ticket_list"))
        self.assertContains(response, "Alice private")
        self.assertNotContains(response, "Bob private")

    @tag("functional")
    def test_owner_can_read_ticket(self):
        self.login(self.alice)
        self.assertContains(self.client.get(reverse("ticket_detail", args=[self.ticket.pk])), "Private content")

    def test_other_user_cannot_read_ticket(self):
        self.login(self.bob)
        self.assertEqual(self.client.get(reverse("ticket_detail", args=[self.ticket.pk])).status_code, 404)

    def test_create_ignores_browser_owner_and_status(self):
        self.login(self.alice)
        response = self.client.post(reverse("ticket_create"), {
            "title": "New", "description": "Text", "owner": self.bob.pk, "status": "closed",
        })
        self.assertEqual(response.status_code, 302)
        ticket = Ticket.objects.get(title="New")
        self.assertEqual(ticket.owner, self.alice)
        self.assertEqual(ticket.status, Ticket.Status.OPEN)

    @tag("functional")
    def test_empty_ticket_rejected(self):
        self.login(self.alice)
        self.client.post(reverse("ticket_create"), {"title": "", "description": ""})
        self.assertEqual(Ticket.objects.count(), 2)

    def test_owner_comment_ignores_forged_author_and_ticket(self):
        self.login(self.alice)
        self.client.post(reverse("comment_create", args=[self.ticket.pk]), {
            "text": "My comment", "author": self.bob.pk, "ticket": self.other.pk,
        })
        comment = Comment.objects.get()
        self.assertEqual(comment.author, self.alice)
        self.assertEqual(comment.ticket, self.ticket)

    def test_other_user_cannot_comment(self):
        self.login(self.bob)
        response = self.client.post(reverse("comment_create", args=[self.ticket.pk]), {"text": "Unauthorized"})
        self.assertEqual(response.status_code, 404)
        self.assertFalse(Comment.objects.exists())

    @tag("functional")
    def test_empty_comment_rejected(self):
        self.login(self.alice)
        response = self.client.post(reverse("comment_create", args=[self.ticket.pk]), {"text": ""})
        self.assertEqual(response.status_code, 400)
        self.assertFalse(Comment.objects.exists())

    def test_regular_user_cannot_access_overview(self):
        self.login(self.alice)
        self.assertEqual(self.client.get(reverse("admin_overview")).status_code, 403)

    def test_regular_user_cannot_change_status_directly(self):
        self.login(self.alice)
        response = self.client.post(reverse("status_change", args=[self.ticket.pk]), {"status": "closed", "is_staff": "true"})
        self.assertEqual(response.status_code, 403)
        self.ticket.refresh_from_db()
        self.assertEqual(self.ticket.status, Ticket.Status.OPEN)

    @tag("functional")
    def test_admin_can_view_both_tickets_and_controls(self):
        self.login(self.admin)
        response = self.client.get(reverse("admin_overview"))
        self.assertContains(response, "Alice private")
        self.assertContains(response, "Bob private")
        self.assertContains(response, '<option value="in_progress"')
        self.assertEqual(self.client.get(reverse("ticket_detail", args=[self.other.pk])).status_code, 200)

    @tag("functional")
    def test_admin_can_comment_on_any_ticket(self):
        self.login(self.admin)
        self.client.post(reverse("comment_create", args=[self.ticket.pk]), {"text": "Support reply"})
        self.assertEqual(Comment.objects.get().author, self.admin)

    @tag("functional")
    def test_admin_can_change_status(self):
        self.login(self.admin)
        self.assertEqual(self.client.post(reverse("status_change", args=[self.ticket.pk]), {"status": "closed"}).status_code, 302)
        self.ticket.refresh_from_db()
        self.assertEqual(self.ticket.status, Ticket.Status.CLOSED)

    @tag("functional")
    def test_invalid_status_rejected(self):
        self.login(self.admin)
        self.assertEqual(self.client.post(reverse("status_change", args=[self.ticket.pk]), {"status": "made_up"}).status_code, 400)
        self.ticket.refresh_from_db()
        self.assertEqual(self.ticket.status, Ticket.Status.OPEN)

    def test_mutations_reject_get(self):
        self.login(self.admin)
        for name in ("comment_create", "status_change"):
            self.assertEqual(self.client.get(reverse(name, args=[self.ticket.pk])).status_code, 405)
        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)

    def test_description_title_and_comment_html_escaped(self):
        payload = '<script>alert("xss")</script>'
        self.ticket.title = payload
        self.ticket.description = payload
        self.ticket.save()
        Comment.objects.create(ticket=self.ticket, author=self.alice, text=payload)
        self.login(self.alice)
        response = self.client.get(reverse("ticket_detail", args=[self.ticket.pk]))
        self.assertContains(response, "&lt;script&gt;", count=3)
        self.assertNotContains(response, "<script>")

    def test_search_treats_sql_input_as_text(self):
        self.login(self.alice)
        response = self.client.get(reverse("ticket_list"), {"q": "' OR 1=1 --"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context["tickets"]), 0)
        self.assertEqual(Ticket.objects.count(), 2)

    def test_csrf_is_required_for_mutations(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        targets = [reverse("ticket_create"), reverse("comment_create", args=[self.ticket.pk]),
                   reverse("status_change", args=[self.ticket.pk]), reverse("logout")]
        for target in targets:
            with self.subTest(target=target):
                self.assertEqual(client.post(target, {"text": "Test", "status": "closed"}).status_code, 403)

    def test_csrf_valid_request_succeeds(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.alice)
        client.get(reverse("ticket_create"))
        token = client.cookies["csrftoken"].value
        response = client.post(reverse("ticket_create"), {
            "title": "CSRF valid", "description": "Test", "csrfmiddlewaretoken": token,
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(Ticket.objects.filter(title="CSRF valid").exists())

    @tag("functional")
    def test_health(self):
        self.assertEqual(self.client.get(reverse("health")).json(), {"status": "ok"})

    @tag("functional")
    def test_password_login_and_post_logout(self):
        self.alice.set_password("temporary-test-password-not-a-real-secret")
        self.alice.save()
        response = self.client.post(reverse("login"), {"username": "alice", "password": "temporary-test-password-not-a-real-secret"})
        self.assertRedirects(response, reverse("ticket_list"))
        self.assertEqual(self.client.post(reverse("logout")).status_code, 302)
        self.assertEqual(self.client.get(reverse("ticket_list")).status_code, 302)


class SettingsConfigurationTests(TestCase):
    settings_path = Path(__file__).resolve().parents[1] / "config" / "settings.py"

    def load_settings(self, env_overrides):
        with patch.dict(os.environ, env_overrides, clear=False):
            return runpy.run_path(str(self.settings_path))

    @tag("functional")
    def test_database_defaults_to_sqlite_when_database_url_missing(self):
        settings_module = self.load_settings({
            "DJANGO_SECRET_KEY": "unit-test-secret-key",
            "DATABASE_URL": "",
        })
        self.assertEqual(settings_module["DATABASES"]["default"]["ENGINE"], "django.db.backends.sqlite3")
        self.assertTrue(str(settings_module["DATABASES"]["default"]["NAME"]).endswith("data/db.sqlite3"))

    def test_database_url_enables_postgresql_and_https_settings(self):
        settings_module = self.load_settings({
            "DJANGO_SECRET_KEY": "unit-test-secret-key",
            "DATABASE_URL": "postgresql://helpdesk@db.example.com:5432/helpdesk",
            "DJANGO_HTTPS": "true",
            "DJANGO_SECURE_SSL_REDIRECT": "true",
            "DJANGO_SECURE_HSTS_SECONDS": "3600",
            "DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS": "true",
            "DJANGO_SECURE_HSTS_PRELOAD": "true",
            "DATABASE_SSL_REQUIRE": "true",
        })
        self.assertEqual(settings_module["DATABASES"]["default"]["ENGINE"], "django.db.backends.postgresql")
        self.assertEqual(settings_module["DATABASES"]["default"]["OPTIONS"]["sslmode"], "require")
        self.assertTrue(settings_module["SESSION_COOKIE_SECURE"])
        self.assertTrue(settings_module["CSRF_COOKIE_SECURE"])
        self.assertEqual(settings_module["SECURE_PROXY_SSL_HEADER"], ("HTTP_X_FORWARDED_PROTO", "https"))
        self.assertTrue(settings_module["SECURE_SSL_REDIRECT"])
        self.assertEqual(settings_module["SECURE_HSTS_SECONDS"], 3600)
        self.assertTrue(settings_module["SECURE_HSTS_INCLUDE_SUBDOMAINS"])
        self.assertTrue(settings_module["SECURE_HSTS_PRELOAD"])
