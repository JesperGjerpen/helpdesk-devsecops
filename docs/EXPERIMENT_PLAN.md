# Plan for the research phase — not implemented in this starter

Ground truth must be defined before testing. Record variant ID, parent/baseline commit, exact diff/location, reproduction, expected tools, expected gate outcome and actual outcomes. A vulnerability that was not introduced successfully is not a tool false negative.

## Scope and threat model

Assets: ticket contents, identities/session cookies, account passwords, source secrets and release integrity.
Attacker: an ordinary authenticated user changing IDs/form fields, an unauthenticated web visitor, or a contributor introducing a vulnerable code/dependency/container change. This is synthetic lab data.
Trust boundaries: browser to Django, Django to SQLite, source to CI, CI to container/test deployment. Authorization is enforced in views; template controls are not a trust boundary.

## Proposed 14 variants

These are candidate cases, not generated vulnerable code or measured findings. Verify exact dependency CVEs/base-image contents when designing those experiments; avoid preselecting unsupported versions as findings without reproduction or advisory evidence.

| ID | Category | Isolated change | Expected evidence |
| --- | --- | --- | --- |
| APP-01 | Authorization | Remove ownership filtering for ticket detail only | Bob can read Alice's ticket; manual/authenticated test. Generic SAST may miss it. |
| APP-02 | Stored XSS | Bypass escaping for comment text only | Browser script execution; authenticated DAST/manual validation. |
| APP-03 | Role bypass | Remove backend status-change role check | Ordinary user can change status; direct request with valid CSRF/session. |
| APP-04 | SQL injection | Replace safe search with input-concatenated raw SQL | Verified SQL behavior; SAST/DAST potential coverage. |
| SEC-01 | Dummy secret | Introduce a synthetic key matching the chosen scanner's documented format | Secret scanner finding; no live credential. |
| SEC-02 | Dummy token | Put a synthetic format-valid token in a tracked config | Secret scanner finding. |
| SEC-03 | Dummy password | Hardcode a dummy password in application code | May require a custom secret rule; document expected detection honestly. |
| DEP-01 | Dependency | Pin a package release with a verified CVE | SCA matching advisory/version range. |
| DEP-02 | Dependency | Different package/advisory, same controls | SCA; document reachability and applicability. |
| DEP-03 | Dependency | Third distinct dependency case | SCA; avoid treating duplicate advisories as independent variants. |
| CFG-01 | Container | Use a base image with a verified vulnerable package | Image CVE scan. |
| CFG-02 | Container config | Run as root | Dockerfile/config analysis; CVE scanning alone may not detect this. |
| CFG-03 | Container config | Request excessive Linux capabilities | Compose/config analysis; distinguish finding from actually exploitable behavior. |
| CFG-04 | Container config | Introduce a privileged container configuration | Config scanner; execute only in an appropriately isolated environment. |

Each variant starts from the same frozen baseline, changing one case at a time. Don't accumulate all variants in a single branch unless explicitly studying combinations. Preserve the baseline parent commit in your dataset.

## Controls and configurations

The manually triggered `.github/workflows/experiment.yml` workflow uses this cumulative matrix:

| Configuration | SAST | SCA | Secrets | Image | Config | DAST | Gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C0 | No | No | No | No | No | No | Observe |
| C1 | Yes | No | No | No | No | No | Observe |
| C2 | Yes | Yes | No | No | No | No | Observe |
| C3 | Yes | Yes | Yes | No | No | No | Observe |
| C4 | Yes | Yes | Yes | Yes | Yes | No | Observe |
| C5 | Yes | Yes | Yes | Yes | Yes | Yes | Observe |
| C6 | Yes | Yes | Yes | Yes | Yes | Yes | Enforce |

Every configuration retains conventional CI and the same ten tagged functional tests. It also builds the app image, migrates and seeds a fresh Compose database, starts the loopback-bound application, probes health, and runs the functional selection against that container before any DAST scan. DAST then runs in a pinned ZAP container attached to the Compose-only network and targets `http://web:8000`; the app remains published only on `127.0.0.1:8000`. Static scanners continue as independent jobs. Disabled scanners are recorded as `NOT_RUN`.

C5 and C6 run the identical scanner set with the same versioned ZAP plan and time limits. C5 records the policy result in observe mode and never promotes. C6 enforces the result; only an `ALLOW` with valid evidence and passing application checks is eligible for simulated promotion. `BLOCK` and `ERROR` prevent promotion in C6. C0–C5 never perform simulated promotion.

The version-controlled `security/zap/automation.yaml` uses `zaproxy/zap-stable` 2.16.1 pinned to manifest-list digest `sha256:7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab`, form-based authentication, cookie session management, spider crawling, passive scanning, active scanning and the `traditional-json` report template. It selects only the `helpdesk` context at the Compose service origin and excludes logout. ZAP uses Alice's synthetic credential and submits the actual Django login form, including its dynamic CSRF token; the plan requires an authentication-success statistic and a request made as Alice to the protected ticket list with HTTP 200, so a login redirect cannot pass validation. Django's normal authentication and CSRF protections remain enabled. The generated JSON report records every ZAP risk class; HIGH blocks, while MEDIUM, LOW and Informational are recorded without independently blocking. Missing, invalid, out-of-scope, unauthenticated or failed/incomplete scan evidence is `ERROR`. ZAP alert thresholds are not used as process exit thresholds, so vulnerability alerts reach the central gate.

The `experiment-dast-results` artifact contains the report, execution metadata and redacted diagnostics. Before upload, the runner redacts the synthetic password, CSRF/session values and authentication/cookie headers from the report and diagnostics. The record includes the enablement and status, ZAP version/digest, source-plan and effective-runtime-plan SHA-256 hashes, authentication validation, report availability, alert and instance counts by risk, scan duration, configured time limits, incomplete/time-limit flags, gate decision and promotion status. Runtime numeric limits are rendered by the runner from validated environment values while the password remains an environment-variable reference. The container job duration includes functional checks and DAST; the DAST duration is recorded separately. Workflow elapsed time uses wall-clock time from the earliest job start to record generation and is not calculated by summing parallel job durations.

### Running a branch experiment

1. Push the research scenario or variant to a Git branch. Use an isolated experiment branch for intentionally vulnerable variants; do not add real credentials or vulnerable changes to `main`.
2. In GitHub, open **Actions → C0-C6 Experiment → Run workflow** and select the branch containing the scenario. The workflow dispatches against that branch's current commit; the resulting `experiment-record` artifact includes its actual SHA.
3. Choose C0–C6 and enter the scenario ID used by the research dataset. Review the `experiment-record`, `experiment-gate-decision`, `experiment-dast-results` (C5/C6) and enabled scanner report artifacts.

The workflow only performs a simulated promotion, and only after C6 returns `ALLOW` and the application checks pass. It has no deployment step or deployment credentials; experiment branches are never deployed publicly. C0–C5 record policy outcomes in observe mode without enforcing vulnerability thresholds. Scanner execution failures or incomplete evidence remain errors in every configuration. Gitleaks returns a successful process status for findings in this experiment workflow so that the JSON report can be evaluated as a policy `BLOCK`, rather than being confused with a scanner execution failure.

The run record captures the commit SHA, scenario ID, configuration, per-scanner status, policy and release decisions, GitHub run identifiers, scanner timing evidence and end-to-end wall-clock duration. Scanner JSON reports are uploaded independently of the gate decision and remain available when a C6 promotion is blocked.

The brief's cumulative configurations measure incremental combined coverage. For RQ2/RQ3, also attribute findings to individual tools; standalone runs are useful where interactions or early pipeline exits change coverage. Deduplicate vulnerability instances by your ground-truth ID, not merely tool finding count.

## Avoid confounding test failures with security-scanner detections

This starter includes baseline regression tests. An intentionally vulnerable authorization branch will fail some of them. Do not count that as a SAST/DAST detection, or let that early exit prevent all scanner measurements.

Keep the verified baseline tests intact on the baseline. For isolated experiment runs, define a separate lab-only measurement workflow: run scanner stages independently, collect every tool's report/exit code even when another stage fails, and evaluate the gate once reports are retained. Store regression-test outcomes separately. Positive reproduction tests document that each variant exists. Document any adaptation of the normal workflow; never silently weaken the normal baseline pipeline.

## Measure the gate, not just scanner output

Record actual deployment attempts/outcomes. Define gate policy explicitly, for example blocking critical findings or committed secrets. A high-severity report does not prove deployment was blocked. Tool crashes/timeouts are incomplete runs, not clean reports. Prefer fail-closed release gates for incomplete scanner runs, while labeling this separately from a vulnerability-based block.

Predeployment controls can block the test deployment. DAST needs a running target, so it can gate later promotion; record "deployed to isolated test" separately from "promoted to release". Never count postdeployment DAST as a predeployment block of the same target.

## Timing and reproducibility

Run the clean baseline and each variant under every selected configuration. Use multiple repetitions (for example 3–5), keep runner/resources and cache policy consistent and record tool versions, rule versions, advisory DB timestamp, image digest, commit, configuration and seed/reset procedure. Distinguish cold-cache/warm-cache timings. Record wall-clock pipeline duration and individual stage duration; parallel stage times cannot simply be summed into total time.

For the planned final workload, use 2 application revisions × 7 configurations × 3 repetitions = 42 workflow executions. This is a proposed workload, not a completed experiment; it excludes pilot runs and separate infrastructure-hardening experiments. Start with one C5 pilot on the hardened baseline, verify the artifacts and authentication status, then use a controlled C6 pilot before scheduling repetitions.

### Local authenticated ZAP pilot

From the repository root in PowerShell, with Docker Desktop running:

```powershell
py scripts/setup_env.py
docker compose build
docker compose run --rm web python manage.py migrate --noinput
docker compose run --rm web python manage.py seed_demo
docker compose up -d --wait --wait-timeout 60
docker compose exec -T web python manage.py test --tag=functional --verbosity 2
py scripts/run_zap.py
py scripts/security_gate.py --reports-dir zap-artifacts --enabled-scanners dast --mode observe --output zap-artifacts/gate-decision.json
docker compose down -v
```

The wrapper reads the synthetic Alice password from the local `.env`, passes it to the ephemeral ZAP container without printing it, removes stale reports before a run, renders numeric limits into a temporary plan (without substituting the credential), removes that plan after execution, and writes status, timing, configuration hashes and redacted diagnostics. Before Automation Framework validation it records the container UID/GID, `HOME`, Java `user.home`, ZAP-home and output-directory writability, and plan readability. It starts ZAP with `-dir` set to the UID-owned `/home/zap/.ZAP` tmpfs; initialization failures are reported separately and leave config validation marked `NOT_RUN`. Check `zap-artifacts/zap-execution.json` for successful initialization, `configuration_validation_started: true`, `status: SUCCESS`, `auth_validation_status: PASSED` and `report_available: true`; then inspect `zap-results.json` and the gate decision. A scan that cannot prove authenticated access is not a successful experiment. The ZAP container is on the isolated Compose network, and scanning is limited to the `web` service origin. Do not use this plan against any other target.

### GitHub Actions pilot and immutable references

Push the infrastructure changes to a review branch, then start **Actions → C0-C6 Experiment** on that branch with `C5` and a pilot scenario ID. C5 includes DAST but observes findings and cannot simulate promotion. Inspect the functional test result, `experiment-dast-results`, `experiment-gate-decision` and `experiment-record`; confirm report availability, Alice authentication validation, pinned image digest, config hash, risk counts, scan duration and time-limit/incomplete flags. Only after a successful C5 pilot should a separate C6 pilot exercise enforcement and promotion eligibility.

To apply the infrastructure to the vulnerable application revision, create a branch from that existing immutable vulnerable reference and cherry-pick only the reviewed infrastructure commit containing the workflow, gate, Compose scanner service, ZAP plan, runner and documentation changes. Verify the commit's changed-file list first; do not copy, reset, replace or regenerate the vulnerable application source or its ground-truth tests. Resolve any conflict by retaining the vulnerable revision's application changes and applying only the required infrastructure changes. Re-run the revision's regression/ground-truth checks and confirm its app diff is unchanged before dispatching.

After all validation, create new uniquely named immutable references for the tested infrastructure and each exact application revision (for example, versioned experiment-infrastructure, hardened-app and vulnerable-app tags). Record each tag's commit SHA and parent/baseline SHA in the run dataset. Never move an existing tag; do not create or push final experiment tags until validation and review are complete.

Summarize detection/false negatives by category, overlap/unique contributions, false positives on the clean baseline, gate decisions and actual blocked releases. False-positive-rate needs a meaningful negative denominator; with only positive variants and one clean baseline, report false-positive counts rather than inventing a population rate. Match detections to their location and vulnerability instance manually instead of trusting alert labels alone.

Use the CSV as an empty measurement template. No experimental results have been produced by this starter.
