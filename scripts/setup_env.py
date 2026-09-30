"""Generate local-only credentials without committing credentials to source."""
import secrets
from pathlib import Path

root = Path(__file__).resolve().parent.parent
(root / "data").mkdir(exist_ok=True)
target = root / ".env"
if target.exists():
    print(".env already exists; preserved. Open it to see your local passwords.")
else:
    values = {
        "DJANGO_SECRET_KEY": secrets.token_urlsafe(48),
        "DJANGO_DEBUG": "false",
        "DJANGO_ALLOWED_HOSTS": "localhost,127.0.0.1",
        "ALICE_PASSWORD": secrets.token_urlsafe(18),
        "BOB_PASSWORD": secrets.token_urlsafe(18),
        "ADMIN_PASSWORD": secrets.token_urlsafe(18),
    }
    target.write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    target.chmod(0o600)
    print("Created .env. Open it locally for Alice, Bob and admin passwords.")
