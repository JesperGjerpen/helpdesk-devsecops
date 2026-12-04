# DAST integration verification

## Local runtime pilot

Validated in an isolated Docker Compose project, `zap-linux-runner-20261203`, using a fresh `helpdesk-data` volume and a simulated Linux Actions identity (`1001:123`):

- Confirmed Docker Engine is Linux-based and Docker Compose is available.
- Pulled the pinned `zaproxy/zap-stable` image and ran ZAP 2.16.1 by its configured immutable digest.
- Built the application image, applied migrations and seeded Alice, Bob, admin and their synthetic tickets.
- In the earlier Linux-container pilot, all 24 Django tests passed; the application and its tests were unchanged by this runner fix.
- The ten tagged functional tests also passed in the earlier Linux-container pilot; they were not rerun during this startup-fix validation.
- Started the application as healthy, bound to `127.0.0.1:8000`; `/healthz/` returned `{"status": "ok"}`.
- Reproduced the Actions startup failure with the pinned image and `--user 1001:123`: the image's `zap` account is UID/GID 1000, UID 1001 has no `/etc/passwd` entry, and Java resolved `user.home` to `?` despite `HOME=/home/zap/`. ZAP then tried `/zap/?/.ZAP`, not the existing `/home/zap/.ZAP` tmpfs.
- Configured `HOME` and Java `user.home` as `/home/zap/.ZAP`, and passed ZAP's supported `-dir /home/zap/.ZAP` option to both startup/configuration validation and scanning. A non-root 1001:123 startup test passed against the pinned image without the prior Java preferences warning.
- The new preflight recorded UID 1001, GID 123, matching `HOME` and Java `user.home`, writable ZAP home and report output, and readable plan. It started ZAP 2.16.1 successfully before configuration validation.
- The authenticated Automation Framework plan passed configuration validation and scanning: `stats.auth.success` passed, and Alice's requestor job requested `/` (the protected `ticket_list` route) with required HTTP 200. Active scan completed in 49 seconds; both passive-scan waits completed. `failOnWarning: true` remains enabled. No timeout or incomplete-scan condition was reported.
- DAST runner duration was 69.094 seconds; total duration including initialization and configuration validation was 97.656 seconds. Configuration validation took 14.219 seconds.
- The `traditional-json` report was generated only for `http://web:8000`; it contained 7 alerts: 4 Informational, 2 Low, 1 Medium and 0 High, with 207, 11, 11 and 0 instances respectively (229 instances total). The informational alerts included ZAP's “ZAP is Out of Date” notice. The version-controlled plan SHA-256 remains `b546a1d115f715dace4c0764397ffcd3c38d56066b33d85c70199dd1a8977c4b`.
- Evaluated the actual report and execution evidence in DAST-only observe mode: `ALLOW`, 0 blocking findings and 0 scanner errors. All 26 security-gate and runner tests passed; Python compilation also passed.

The pilot uncovered and corrected several integration issues: the ZAP home tmpfs needed the scanner user's ownership; the private Compose hostname `web` needed to be included in Django's allowed hosts; the Automation Framework did not accept variable placeholders in integer duration fields, so the runner now renders them into a temporary plan; a URL job-test format was incompatible with the intended check, so the plan now uses ZAP's requestor job with an explicit authenticated HTTP 200 expectation; and the plan's prior generic duration setting was rejected by the pinned framework version, so the wrapper enforces the overall plan timeout. Browser-based auth was also piloted but did not submit the form reliably; the working plan uses ZAP's supported form authentication and submits Django's dynamic CSRF token without disabling CSRF protection.

## Other checks and remaining validation

- PyYAML parsed the workflow, Compose configuration and Automation Framework plan; `docker compose --profile dast config --quiet` passed.
- All workflow `run:` blocks passed `bash -n`; `git diff --check` passed.
- The host-Windows Django run previously had one failure due to a test's POSIX-only path suffix assertion. The Linux-container run above passed all 24 tests, including that case; no application or test behavior was changed.
- GitHub Actions C5 run `47138407142` on commit `c45770f869bf90e07d1a0c6bc279db91cb198e84` failed during ZAP initialization with `Unable to create home directory: /zap/?/.ZAP/`. The gate correctly returned `ERROR`; other scanners completed. The correction passed the Linux-style local UID/GID pilot above, but GitHub Actions has not yet been rerun, so CI compatibility is not confirmed. No full C5/C6 Actions run or multi-scanner gate rerun has been performed.
- No final experiment runs or release promotion were performed. Existing vulnerability scenarios and Git tags were not changed.

The Docker pilot environment was stopped and its isolated database volume removed after verification. The local `.env` remains ignored by Git; no credentials, cookies or session tokens were added to tracked files.
