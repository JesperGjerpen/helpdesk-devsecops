# Starter verification

Verified in this workspace using Python 3.12.14 and Django 5.2.17:

- All 22 Django tests passed.
- Django system check found no issues.
- `makemigrations --check --dry-run` found no missing model migrations.
- A fresh SQLite database migrated successfully.
- Demo seeding succeeded twice without duplicating sample tickets.
- A live local Django server passed HTTP health, Alice/Bob/admin password login, private-ticket-list and administrator-overview checks.

Not executed here: Docker image build, Compose runtime, Windows-specific setup and the remote GitHub Actions workflow. Docker is unavailable in this workspace. The supplied CI workflow is intended to verify the container when you push the project.

No security scanners or deliberate vulnerability experiments have run. No detection or performance research results are claimed. The starter is a baseline candidate for a controlled local lab; verify Docker/CI and freeze versions before experimental runs.
