# Helpdesk DevSecOps starter — step 1

A small Django application for the Cyber 3 DevSecOps project. Open this folder in VS Code. You do not need to recreate the project or paste code from the chat: the source is included.

**What is complete:** login/logout, private tickets, comments, administrator status controls, safe title search, database migrations, demo-data creation, 22 baseline tests, Docker configuration and an initial GitHub Actions test/build workflow.

**What comes later:** security scanners, scanner-based security gates, the 12–16 vulnerability variants, controlled comparison runs, and research analysis. This is a local lab baseline candidate, not a publicly hardened service. Freeze your baseline only after you also validate Docker and CI locally.

## 1. Where each component belongs

| Component | Where it runs or is stored | Purpose |
| --- | --- | --- |
| VS Code | Your Windows laptop | Edit Python, HTML, YAML and documentation. It is an editor, not hosting. |
| Python 3.12 | Your laptop | Generate the local settings file; optionally run Django without Docker. |
| Docker Desktop with Compose | Your laptop, using Linux containers | Build and run the application consistently. |
| Django backend and HTML frontend | One Docker container | Django handles requests and renders HTML; no separate frontend server is needed. |
| SQLite database | `helpdesk-data` Docker volume | Stores users, sessions, tickets and comments across container restarts. No database cloud service is needed. |
| Browser | Your laptop | Visit http://127.0.0.1:8000. |
| Git repository | Local folder, then a private GitHub repository | Track the baseline, later experiment branches and pipeline configuration. |
| GitHub Actions | GitHub-hosted Linux runner | Run tests, build the image and start a temporary test deployment on the runner. It disappears after the job. |
| Security scanners, later | CI runner, against code/dependencies/image/test container | Produce findings and security-gate decisions. |
| Persistent test deployment, if needed later | Private Linux VM or university lab machine | Optional shared environment, separate from the laptop and production. |

For step 1 there is **no need for paid or public hosting**. Your laptop is the application host. The supplied Compose configuration binds its published port to `127.0.0.1`, so it is reachable from that laptop only.

The backend is a Django web server with HTML routes. The project says backend/API: this supplies the backend without a separate REST API. Confirm with your supervisor if they specifically require a JSON API.

If you later run a scanner in another container, `localhost` refers to that scanner container. On the same Compose network, its target is `http://web:8000`, not the laptop's `localhost`. A Kali VM also has a different loopback address. For the first milestone, browse and test from Windows; configure any VM access separately rather than opening the lab to the internet.

## 2. Install the local tools

1. Install VS Code, Python 3.12 and Git for Windows.
2. Install/start Docker Desktop; use its WSL 2 backend and Linux containers.
3. In VS Code, install Microsoft's Python extension. The Docker extension is optional.
4. Extract the ZIP to a normal project folder, for example `C:\Projects\helpdesk-devsecops`.
5. Choose **File → Open Folder**, selecting the folder containing `manage.py`, `Dockerfile`, `compose.yaml` and `README.md`.
6. Open **Terminal → New Terminal**. The following commands use Windows PowerShell.

Check tools:

```powershell
py -3.12 --version
git --version
docker --version
docker compose version
```

If `py -3.12` is not found, install Python 3.12 with the Windows launcher or use `python` if that points to Python 3.12. Docker itself runs Python inside the container, but this guide also uses local Python to generate `.env`.

## 3. Create local settings and credentials

In the project folder:

```powershell
py -3.12 scripts/setup_env.py
```

This creates `.env` with a random Django secret key and three different random passwords. Open `.env` in VS Code to read them. Usernames are exactly `alice`, `bob`, `admin`; passwords correspond to `ALICE_PASSWORD`, `BOB_PASSWORD`, `ADMIN_PASSWORD`.

The script preserves an existing `.env`. Credentials are not included in the downloaded package and `.env` is excluded from Git and Docker's build context. Do not publish this file or paste its values into the report.

`seed_demo` creates missing users; it does not update existing passwords. Editing a password in `.env` alone will not change an existing database account. To obtain a fresh lab state, follow the reset procedure below.

## 4. Build, initialize and start Docker

Run these commands in order:

```powershell
docker compose build
docker compose run --rm web python manage.py migrate
docker compose run --rm web python manage.py seed_demo
docker compose up -d --wait --wait-timeout 60
```

What happens:

- `build` creates an image containing Python, Django and your application code.
- `migrate` creates the SQLite database tables from the committed migrations.
- `seed_demo` creates the accounts and one sample ticket for Alice and Bob.
- `up` starts the web container and waits for its health check.

Open **http://127.0.0.1:8000** on Windows. Log in using a password from `.env`.

There is no Django `/admin/` site here. The helpdesk administrator page is `/staff/`, available only to the `admin` account. In this small application, Django's `is_staff` field represents the helpdesk administrator role; `admin` is not a superuser.

Useful commands:

```powershell
docker compose ps
docker compose logs -f web
docker compose exec web python manage.py test --verbosity 2
docker compose down
```

Press Ctrl+C to leave log streaming. `down` stops the container and retains the database volume.

Source files are copied into the image, not mounted live. After editing source in VS Code:

```powershell
docker compose up -d --build --wait
```

After changing models, create migrations and keep them in source control. The native Python workflow below is convenient for this; then rebuild the container and run `migrate` before restarting it. Ordinary view/template changes need no migration.

The image uses a non-root user, and Compose drops Linux capabilities and requests `no-new-privileges`. These are starting controls; scanner results still need evaluation. The Python base-image tag is mutable. Record the exact image ID/digest before research experiments, then pin an appropriate digest when freezing the experimental environment.

## 5. Verify the first milestone yourself

Use two different browser profiles or one normal and one private window to keep Alice and Bob's sessions separate.

| Action | Expected result |
| --- | --- |
| Open `/` while logged out | Redirect to `/login/`. |
| Log in as Alice | Only Alice's tickets appear. |
| Alice creates a ticket | It belongs to Alice, with status Open. |
| Copy Alice's ticket URL and open it as Bob | 404. The ticket is not exposed. |
| Bob submits a comment to Alice's ticket using a direct request | Rejected; no comment saved. |
| Alice directly posts a status change | 403; status unchanged. |
| Log in as admin and open `/staff/` | All tickets and status controls appear. |
| Admin changes a ticket to Closed | Status updates. |
| Alice creates a ticket containing `<script>alert('test')</script>` in the description | Literal text displays; no script executes. |
| Search for `' OR 1=1 --` | Treated as a search string, not SQL. |
| POST a form without a CSRF token | 403. |

A forged-request authorization test needs a **valid session and CSRF token**. Otherwise a CSRF rejection can mask a missing authorization check. The automated ownership/role tests isolate authorization; separate tests check CSRF.

Run:

```powershell
docker compose exec web python manage.py check
docker compose exec web python manage.py makemigrations --check --dry-run
docker compose exec web python manage.py test --verbosity 2
```

Expected: no system-check issues, no missing migrations, 22 passing tests. Passing these checks establishes specific properties, not proof that the entire application is vulnerability-free.

## 6. Understand the code before changing it

| File | What you should understand |
| --- | --- |
| `tickets/models.py` | Ticket/Comment fields, foreign keys and status choices. User is Django's built-in model. |
| `tickets/forms.py` | Accepted browser fields. Owner, author and ticket relationships cannot be mass-assigned. |
| `tickets/views.py` | Server-side ownership policy, role checks and request handling. |
| `tickets/urls.py` | URL-to-view mapping. |
| `templates/` | HTML pages, escaping and CSRF tokens. |
| `config/settings.py` | Database, authentication middleware, session cookies and environment settings. |
| `tickets/migrations/0001_initial.py` | Versioned database schema. |
| `tickets/management/commands/seed_demo.py` | Repeatable creation of lab accounts and sample tickets. |
| `tickets/tests.py` | Executable examples of the baseline security requirements. |
| `Dockerfile` | Image build and runtime user. |
| `compose.yaml` | Port mapping, local environment and persistent database. |
| `.github/workflows/ci.yml` | Test/build/temporary-deployment automation. |

Example request flow when Alice reads ticket 1:

1. Browser sends `GET /tickets/1/` with its session cookie.
2. Django resolves the session and loads Alice as `request.user`.
3. `ticket_detail` calls `visible_tickets(request.user)`.
4. For ordinary users, the database query is restricted to `owner=Alice`.
5. `get_object_or_404` returns the ticket only if it exists within that restricted query.
6. Django renders the template with HTML escaping enabled.

For creation, a ModelForm accepts only title and description. The server assigns `ticket.owner = request.user` and the model supplies the initial status. For comments, the server assigns both ticket and author.

Django's ORM parameterizes the title search. Passwords are hashed through Django's user methods. Role checks remain application code: Django does not automatically know which user owns a helpdesk ticket.

## 7. Optional: run directly in Python for easier editing

This is an alternative development workflow. Do not run both versions on port 8000 simultaneously. Native Python and Docker use different database locations: native uses `data/db.sqlite3`; Docker uses its named volume.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts/setup_env.py
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe manage.py seed_demo
.\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000
```

You do not need to activate the virtual environment or change PowerShell execution policy with these commands. Select `.venv\Scripts\python.exe` via **Python: Select Interpreter** in VS Code. Ctrl+C stops the server; native runserver reloads Python changes automatically.

To create migrations after a model change:

```powershell
.\.venv\Scripts\python.exe manage.py makemigrations tickets
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe manage.py test
```

Commit the new migration file. For Docker, rebuild and run the same `migrate` command in a one-off web container before starting the new image.

## 8. Put the code in GitHub and verify CI

First initialize local Git:

```powershell
git init
git add .
git status
git commit -m "Add helpdesk baseline candidate"
git branch -M main
```

Before committing, verify `.env` and database files do not appear in `git status`. Configure your Git name/email if Git requests them.

Create an empty private GitHub repository (do not initialize another README there). Replace `YOUR-USERNAME` below with your actual account:

```powershell
git remote add origin https://github.com/YOUR-USERNAME/helpdesk-devsecops.git
git push -u origin main
```

Open the GitHub repository's **Actions** tab. The workflow will:

1. Install Python dependencies and generate disposable environment values.
2. Check Django configuration and migration consistency.
3. Run the 22 tests.
4. Build the Docker image only after the test job succeeds.
5. Migrate/seed a fresh Docker volume, start a temporary application, and check `/healthz/`.
6. Remove the temporary deployment and volume.

This workflow does **not** install SAST, SCA, secret or container scanners yet. Its `needs: tests` condition is a test/build dependency, not the project's required scanner-based security gate. It also does not deploy to your laptop. GitHub-hosted runners cannot access a service at your laptop's `localhost`.

After your local Docker tests and GitHub workflow pass:

```powershell
git tag baseline-v1
git push origin baseline-v1
```

Record `git rev-parse HEAD`, Python/dependency versions, Docker version and base-image digest in your experiment notes. Keep the verified baseline as a reference. Add security controls later in their own commits.

## 9. Reset to known demo data

For a fresh Docker database, the following **deletes all lab tickets, comments and accounts in the Compose volume**:

```powershell
docker compose down -v
docker compose build
docker compose run --rm web python manage.py migrate
docker compose run --rm web python manage.py seed_demo
docker compose up -d --wait
```

The existing `.env` is preserved, so new accounts use the same local passwords. Running just `seed_demo` is idempotent but is not a full database reset.

For native Python, stop runserver, delete `data/db.sqlite3` and repeat `migrate`/`seed_demo`. Keep native and Docker reset procedures separate.

## 10. Work after step 1

The attached brief asks for at least 3–4 security controls, an automated security gate, approximately 12–16 controlled variants, comparison configurations C0–C5 and an experimental report. Use `docs/EXPERIMENT_PLAN.md` and `docs/results-template.csv` as starting points.

Suggested order:

1. Verify/tag the application baseline.
2. Integrate SAST, SCA, secret scanning and container scanning, retaining machine-readable outputs.
3. Add a gate based on documented findings/severity policy, then a temporary test deployment behind that gate.
4. Add DAST against that deployment, with authenticated coverage where needed.
5. Define each vulnerability's ground truth before running scanners.
6. Compare configurations and record findings, misses, gate outcomes and timings.

DAST after test deployment cannot count as detection **before that deployment**. Define whether its gate stops promotion to a later release stage. Keep these outcomes separate in the results.

If a persistent target becomes necessary, use a private Linux lab VM with Docker and a deployment mechanism you control. Keep the intentionally vulnerable variants inside the controlled lab. Remote/public hosting requires a separate deployment design: production WSGI serving, HTTPS, secure cookies, secrets management and login-abuse controls. This starter intentionally uses Django's local research/development server and has no login rate limiting.

## Troubleshooting

- **Cannot connect to Docker daemon:** start Docker Desktop and check Linux-container mode.
- **Port 8000 in use:** stop native runserver/another container. Alternatively change the Compose host side to `127.0.0.1:8002:8000` and browse port 8002.
- **Missing `.env` or secret key:** run `py -3.12 scripts/setup_env.py` from the extracted project root.
- **No such table:** run Docker `migrate`; native migration does not initialize the Docker volume.
- **Old code appears:** rebuild with `docker compose up -d --build --wait`.
- **Incorrect password after editing `.env`:** seed preserves existing users; reset the disposable database or change the password with Django's `changepassword` command.
- **403 on a form:** use the same host (`127.0.0.1`) throughout, enable browser cookies and submit the actual form, which includes its CSRF token.
- **GitHub workflow missing:** ensure `.github/workflows/ci.yml` was included when extracting the ZIP and committed.

## References

- Project scope: supplied Cyber3_DevSecOps_Project_Expectations.docx(1).pdf, sections 3–10.
- Django security: https://docs.djangoproject.com/en/5.2/topics/security/
- Django authentication: https://docs.djangoproject.com/en/5.2/topics/auth/default/
- Docker Compose: https://docs.docker.com/compose/gettingstarted/
- Docker published ports: https://docs.docker.com/get-started/docker-concepts/running-containers/publishing-ports/
- GitHub Python CI: https://docs.github.com/en/actions/tutorials/build-and-test-code/python
