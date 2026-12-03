# DAST integration verification

## Local runtime pilot

Validated in an isolated Docker Compose project, `dast-pilot-20261203`, using a freshly recreated `helpdesk-data` volume:

- Confirmed Docker Engine is Linux-based and Docker Compose is available.
- Pulled the pinned `zaproxy/zap-stable` image and ran ZAP 2.16.1 by its configured immutable digest.
- Built the application image, applied migrations and seeded Alice, Bob, admin and their synthetic tickets.
- Ran all 24 Django tests in the Linux container: all passed.
- Ran the ten tagged functional tests in the Linux container: all passed.
- Started the application as healthy, bound to `127.0.0.1:8000`; `/healthz/` returned `{"status": "ok"}`.
- Validated the rendered Automation Framework plan with the pinned image.
- Completed the authenticated ZAP plan: `stats.auth.success` passed, and the requestor job requested `/` (the protected `ticket_list` route) as Alice with expected HTTP 200. Active scanning completed in 6 minutes 22 seconds; both passive-scan waits completed. `failOnWarning: true` was enabled, so a failed requestor status check or other Automation Framework warning cannot pass silently. No plan timeout or incomplete-scan condition was reported.
- The final DAST execution duration was 399.875 seconds (6 minutes 39.875 seconds); total runner duration, including configuration validation, was 414.734 seconds (6 minutes 54.734 seconds). The Automation Framework configuration check passed in 14.843 seconds.
- The `traditional-json` report was generated for only `http://web:8000`. It contained 7 alerts: 4 Informational, 2 Low, 1 Medium and 0 High, with 218, 11, 12 and 0 instances respectively (241 instances total). The informational alerts included ZAP's own “ZAP is Out of Date” notice. The version-controlled configuration SHA-256 was `b546a1d115f715dace4c0764397ffcd3c38d56066b33d85c70199dd1a8977c4b`.
- Evaluated the actual report and execution evidence with `scripts/security_gate.py` in observe mode, requiring DAST only: `ALLOW`, 0 blocking findings and 0 scanner errors. The valid report was counted as 241 findings/instances across 7 alerts; no HIGH-risk findings blocked.
- Re-ran the security-gate and ZAP runner unit suites: all 23 tests passed. Python compilation also passed.

The pilot uncovered and corrected several integration issues: the ZAP home tmpfs needed the scanner user's ownership; the private Compose hostname `web` needed to be included in Django's allowed hosts; the Automation Framework did not accept variable placeholders in integer duration fields, so the runner now renders them into a temporary plan; a URL job-test format was incompatible with the intended check, so the plan now uses ZAP's requestor job with an explicit authenticated HTTP 200 expectation; and the plan's prior generic duration setting was rejected by the pinned framework version, so the wrapper enforces the overall plan timeout. Browser-based auth was also piloted but did not submit the form reliably; the working plan uses ZAP's supported form authentication and submits Django's dynamic CSRF token without disabling CSRF protection.

## Other checks and remaining validation

- PyYAML parsed the workflow, Compose configuration and Automation Framework plan; `docker compose --profile dast config --quiet` passed.
- All workflow `run:` blocks passed `bash -n`; `git diff --check` passed.
- The host-Windows Django run previously had one failure due to a test's POSIX-only path suffix assertion. The Linux-container run above passed all 24 tests, including that case; no application or test behavior was changed.
- The GitHub Actions workflow itself has not been run. `actionlint` was not installed, and no C5/C6 multi-scanner workflow run was performed. The live gate pilot intentionally evaluated DAST alone rather than manufacturing evidence for the other scanners.
- No final experiment runs or release promotion were performed. Existing vulnerability scenarios and Git tags were not changed.

The Docker pilot environment was stopped and its isolated database volume removed after verification. The local `.env` remains ignored by Git; no credentials, cookies or session tokens were added to tracked files.
