import os
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from tickets.models import Ticket

class Command(BaseCommand):
    help = "Create Alice, Bob, admin and two tickets. Existing accounts are preserved."

    @transaction.atomic
    def handle(self, *args, **options):
        User = get_user_model()
        accounts = {}
        for name, staff in [("alice", False), ("bob", False), ("admin", True)]:
            user = User.objects.filter(username=name).first()
            if user is None:
                password = os.environ.get(f"{name.upper()}_PASSWORD")
                if not password:
                    raise CommandError(f"Missing {name.upper()}_PASSWORD. Run setup_env.py.")
                user = User(username=name, is_staff=staff, is_superuser=False)
                validate_password(password, user)
                user.set_password(password)
                user.save()
            elif user.is_staff != staff:
                raise CommandError(f"Unexpected role for {name}; use a fresh lab database.")
            accounts[name] = user
        for name in ("alice", "bob"):
            Ticket.objects.get_or_create(
                owner=accounts[name], title=f"{name.title()}'s demo ticket",
                defaults={"description": f"Private support request for {name}."},
            )
        self.stdout.write(self.style.SUCCESS("Demo data ready: alice, bob, admin. Passwords are in your .env."))
