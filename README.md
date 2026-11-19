# Helpdesk DevSecOps Lab V2

Containerized Django helpdesk application for the Cyber 3 project, **Design and Experimental Evaluation of a DevSecOps Platform for Secure Software Delivery**.

The application provides a baseline for evaluating security controls. Controlled vulnerability variants will be developed in separate commits or branches after the baseline has been recorded.

## Project status

| Component | Status |
| --- | --- |
| Login/logout, tickets, comments and administrator controls | Implemented |
| Docker deployment and persistent SQLite database | Running locally |
| Cross-user ticket access | Manually verified: Bob receives 404 for Alice's ticket |
| Automated application tests | 22 tests passed locally on 30 September 2026 |
| Git baseline commit/tag | To be confirmed in the local repository |
| GitHub Actions application workflow | Included: checks, tests, image build and health probe |
| Security scanning workflow | Included: Semgrep SAST, Trivy SCA/configuration/image scans and Gitleaks |
| Scanner-based security gate | Reports are uploaded as artifacts; enforcement thresholds are still being evaluated |
| Controlled vulnerability dataset and evaluation | Planned |

## Architecture

| Component | Environment |
| --- | --- |
| Source editing | VS Code on Windows |
| Application | Django with server-rendered HTML, in Docker Desktop (Gunicorn in container runtime) |
| Database | SQLite in the `helpdesk-data` Docker volume (local baseline) |
| Version control | Git; private GitHub repository |
| CI | GitHub Actions: tests, image build and temporary deployment |
| Manual security testing | Browser/Caido; Kali VM connection planned separately |

Default application address: http://127.0.0.1:8000.

The application port is bound to Windows loopback. A Kali VM cannot reach it through its own `127.0.0.1`; VMware host networking and application host settings must be configured separately for VM testing.

The application exposes `GET /healthz/` for Docker and CI health checks. The endpoint verifies that Django can reach the configured database and returns `{"status": "ok"}` when healthy.

## Prerequisites

- Docker Desktop running with Linux containers and Docker Compose.
- Git for Windows.
- Python 3 available through `py` for the environment-generation script.
- VS Code or another source editor.

The container supplies Python 3.12 for the application. Native development outside Docker requires a separate Python environment.

Commands below use PowerShell from the project root containing `manage.py` and `compose.yaml`.

## Resume an existing local installation

Start Docker Desktop, then run:

```powershell
docker compose up -d --wait --wait-timeout 60
docker compose exec web python manage.py test
```

Open http://127.0.0.1:8000. Existing accounts, passwords and tickets remain in the database volume. No new migration or seeding step is required unless the schema changes or the database is recreated.

## First-time installation

### 1. Generate local configuration

```powershell
py scripts/setup_env.py
```

The script creates `.env` containing a Django secret key and generated account passwords. An existing `.env` is preserved.

| Username | Initial password setting | Role |
| --- | --- | --- |
| `alice` | `ALICE_PASSWORD` | Ordinary user |
| `bob` | `BOB_PASSWORD` | Ordinary user |
| `admin` | `ADMIN_PASSWORD` | Helpdesk administrator |

`.env` is excluded from Git. Each collaborator generates a separate local file and database.

### 2. Confirm database-directory permissions

The `Dockerfile` database-directory instruction must include write permission for the application user:

```dockerfile
RUN mkdir -p /app/data && chown app:app /app/data && chmod 700 /app/data
```

Replace the corresponding instruction if it ends after `chown`. This corrects the read-only directory mode encountered during the initial Windows setup. Rebuilding the image does not change permissions on an existing named volume; see Troubleshooting for that case.

### 3. Build and initialize

```powershell
docker compose build
docker compose run --rm web python manage.py migrate
docker compose run --rm web python manage.py seed_demo
docker compose up -d --wait --wait-timeout 60
```

Open http://127.0.0.1:8000 and sign in. The administrator overview is `/staff/`.

`seed_demo` creates missing accounts and sample tickets. It does not overwrite existing passwords or reset all database contents.

## Access rules

| Action | Ordinary user | Administrator |
| --- | --- | --- |
| Create a ticket | Allowed | Allowed |
| List/read tickets | Own tickets | All tickets |
| Add comments | Own tickets | All tickets |
| Change ticket status | Denied | Allowed |

Ownership and roles are checked in the backend. Owner and author values are derived from the authenticated session. Templates escape ticket and comment text; state-changing forms include CSRF tokens. Search uses Django's ORM.

Password-strength validation belongs to the baseline. Any removal of validators must be recorded as a separate experimental change. The helpdesk administrator role uses `is_staff`; the sample admin account is not a Django superuser.

## Verification

```powershell
docker compose exec web python manage.py check
docker compose exec web python manage.py makemigrations --check --dry-run
docker compose exec web python manage.py test --verbosity 2
```

Expected results: no system-check issues, no missing migrations and 22 passing tests.

Deployment-readiness check:

```powershell
python manage.py check --deploy --fail-level WARNING
```

Manual authorization check:

1. Sign in as Alice and open a ticket.
2. Copy the ticket's URL.
3. Open an incognito window and sign in as Bob.
4. Open Alice's ticket URL in Bob's window.
5. Confirm a 404 response.

Bob must be authenticated to test cross-user authorization. An unauthenticated request tests only the login requirement. Administrator status changes should also be checked manually.

## Password changes

```powershell
docker compose exec web python manage.py changepassword alice
```

Substitute `bob` or `admin` as required. Password input is hidden in the terminal. Django stores password hashes in the database; editing `.env` does not change an existing account's password.

## Routine commands

| Operation | Command |
| --- | --- |
| Container status | `docker compose ps` |
| Follow application logs | `docker compose logs -f web` |
| Apply source changes | `docker compose up -d --build --wait` |
| Stop containers | `docker compose stop` |
| Remove containers, retain database | `docker compose down` |
| Restart existing installation | `docker compose up -d --wait` |

Source files are copied into the image. Saved source changes require an image rebuild. Template/view changes do not require database migrations; model changes may require them.

## Hosting

The application is hosted locally with Docker Desktop and Docker Compose. The Compose
configuration runs Django with Gunicorn in the container and stores the SQLite database
in the persistent `helpdesk-data` Docker volume.

GitHub Actions runs validation in temporary Linux containers on GitHub-hosted runners;
it does not provide application hosting or deploy the application.

## GitHub setup

### 1. Prepare the baseline

Restore password validators if they were removed. Confirm the Dockerfile permission fix and replace the previous README with this file. Run the tests against the rebuilt image.

For a project not yet initialized in Git:

```powershell
git init
git branch -M main
```

Stage and inspect the project:

```powershell
git add .
git status
git ls-files -- .env data/*.sqlite3
```

The final command should produce no output. `.env` and local databases must not be tracked. `.env.example` and `data/.gitkeep` may be committed. If a secret/database file is staged, remove it from tracking and correct `.gitignore` before committing.

```powershell
git commit -m "Save verified helpdesk baseline and documentation"
```

If the baseline was already committed and no files changed, Git will report nothing to commit. Existing history should be retained.

Check for an existing baseline tag:

```powershell
git tag --list baseline-v1
```

If no tag is listed, create it after verifying the baseline:

```powershell
git tag baseline-v1
```

An existing tag identifies its original commit; do not move it to later documentation or scanner changes. A documentation commit after the baseline tag is acceptable.

### 2. Create the remote repository

On GitHub, create a **private** repository named `helpdesk-devsecops`. Leave README, licence and `.gitignore` initialization disabled because these files/history already exist locally.

Replace `YOUR-USERNAME` with the repository owner's GitHub username:

```powershell
git remote add origin https://github.com/YOUR-USERNAME/helpdesk-devsecops.git
git push -u origin main
git push origin baseline-v1
```

Complete GitHub authentication if prompted. If `origin` already exists, inspect `git remote -v` and use the existing remote if correct rather than adding it again.

### 3. Add the collaborator

In the GitHub repository, open **Settings → Collaborators → Add people**. Select the partner's GitHub account and send the invitation. Access becomes available after acceptance.

The partner clones the repository on their own computer:

```powershell
git clone https://github.com/YOUR-USERNAME/helpdesk-devsecops.git
cd helpdesk-devsecops
```

Then follow First-time installation. The clone contains code and documentation, not the first developer's `.env`, database or changed passwords. On the same laptop, use the existing installation and Resume instructions instead.

### 4. Check CI and security scans

Open the repository's **Actions** tab after pushing. The supplied workflow checks configuration/migrations, runs tests, builds a Docker image, initializes a fresh database, starts a temporary deployment and checks `/healthz/`.

The `Security Scanning` workflow runs on pushes and pull requests targeting `main` or `develop`, and can also be started manually. It currently includes:

- **Semgrep SAST** with Python, Django and security-audit rules.
- **Trivy SCA** for vulnerable Python dependencies.
- **Gitleaks** for secrets in the complete Git history.
- **Trivy container image scanning** for OS and library vulnerabilities.
- **Trivy configuration scanning** for supported repository configuration files.

Each scan writes a JSON report and uploads it as a GitHub Actions artifact, including when a scan reports findings. The current workflow is intended to collect evidence while the experiment's severity thresholds and blocking security gate are evaluated. CI runs on GitHub's runner and does not deploy to either developer's laptop.

### 5. Collaborate through branches

Start changes from an updated `main` with no uncommitted work:

```powershell
git switch main
git pull --ff-only
git switch -c feature/security-scans
```

After editing and verification:

```powershell
git add .
git diff --cached
git commit -m "Add initial security scanning"
git push -u origin feature/security-scans
```

Open a pull request targeting `main` for partner review. Vulnerability variants should branch from the documented experiment baseline and remain separate from the secure mainline.

## Troubleshooting

### SQLite: unable to open database file

Check folder ownership and permissions:

```powershell
docker compose run --rm web python -c "import os; from pathlib import Path; p=Path('/app/data'); print('User:', os.getuid()); print('Owner:', p.stat().st_uid); print('Mode:', oct(p.stat().st_mode & 0o777)); print('Writable:', os.access(p, os.W_OK))"
```

Expected: user/owner `10001`, mode `0o700` and writable `True`. If ownership is incorrect, repair it with a one-off container:

```powershell
docker compose run --rm --user root --cap-add CHOWN --cap-add DAC_OVERRIDE web chown -R 10001:10001 /app/data
```

Then apply folder permissions as the application user:

```powershell
docker compose run --rm web chmod 700 /app/data
```

Retry `migrate`. The temporary ownership-repair container does not change the application's normal runtime user.

### Other common issues

| Symptom | Resolution |
| --- | --- |
| Docker daemon unavailable | Start Docker Desktop. |
| Python 3.12 launcher unavailable | Use `py scripts/setup_env.py` with an installed Python 3; the application uses container Python. |
| No such database table | Run `migrate` against the Docker volume. |
| Saved source changes absent | Rebuild the image. |
| `.env` password differs from login | Use `changepassword`; existing accounts are preserved by seeding. |
| Port 8000 occupied | Stop the conflicting process or change the Compose host port. |

## Resetting lab data

The following deletes the application's Docker database volume, including all accounts, comments and tickets. It is not required for normal shutdown or handover.

```powershell
docker compose down -v
docker compose build
docker compose run --rm web python manage.py migrate
docker compose run --rm web python manage.py seed_demo
docker compose up -d --wait
```

New accounts use the initial passwords in `.env`.

## Remaining project work

1. Verify the initial workflow on GitHub.
2. Implement and document scanner severity thresholds and a blocking security gate.
3. Add DAST against the isolated test deployment if included in scope.
4. Define approximately 12–16 controlled vulnerability variants and their expected outcomes.
5. Compare control configurations, detection coverage, gate outcomes and execution overhead.

Baseline regression failures must be recorded separately from scanner findings. An early test failure must not prevent collection of scanner results in the measurement workflow. DAST requires an already running target; its gate can prevent later promotion, not the test deployment that precedes it.

Methodology and results templates are in `docs/EXPERIMENT_PLAN.md` and `docs/results-template.csv`. Passing the baseline tests establishes specific tested properties, not absence of all vulnerabilities. Local research and hosting use Docker Compose with SQLite. Scanner reports are retained as workflow artifacts for 30 days.

## Documentation

- [Django security](https://docs.djangoproject.com/en/5.2/topics/security/)
- [Docker Compose](https://docs.docker.com/compose/gettingstarted/)
- [Adding local code to GitHub](https://docs.github.com/en/migrations/importing-source-code/using-the-command-line-to-import-source-code/adding-locally-hosted-code-to-github)
- [Inviting repository collaborators](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/repository-access-and-collaboration/inviting-collaborators-to-a-personal-repository)

<!-- Supervisor demo: testing GitHub Actions -->
