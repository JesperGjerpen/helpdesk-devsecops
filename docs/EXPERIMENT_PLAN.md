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

C0 = no security scanners; C1 = SAST; C2 = SAST+SCA; C3 adds secret scanning; C4 adds container scanning; optional C5 adds DAST. "No security scanners" does not mean no authentication/escaping in the application.

The brief's cumulative configurations measure incremental combined coverage. For RQ2/RQ3, also attribute findings to individual tools; standalone runs are useful where interactions or early pipeline exits change coverage. Deduplicate vulnerability instances by your ground-truth ID, not merely tool finding count.

## Avoid confounding test failures with security-scanner detections

This starter includes baseline regression tests. An intentionally vulnerable authorization branch will fail some of them. Do not count that as a SAST/DAST detection, or let that early exit prevent all scanner measurements.

Keep the verified baseline tests intact on the baseline. For isolated experiment runs, define a separate lab-only measurement workflow: run scanner stages independently, collect every tool's report/exit code even when another stage fails, and evaluate the gate once reports are retained. Store regression-test outcomes separately. Positive reproduction tests document that each variant exists. Document any adaptation of the normal workflow; never silently weaken the normal baseline pipeline.

## Measure the gate, not just scanner output

Record actual deployment attempts/outcomes. Define gate policy explicitly, for example blocking critical findings or committed secrets. A high-severity report does not prove deployment was blocked. Tool crashes/timeouts are incomplete runs, not clean reports. Prefer fail-closed release gates for incomplete scanner runs, while labeling this separately from a vulnerability-based block.

Predeployment controls can block the test deployment. DAST needs a running target, so it can gate later promotion; record "deployed to isolated test" separately from "promoted to release". Never count postdeployment DAST as a predeployment block of the same target.

## Timing and reproducibility

Run the clean baseline and each variant under every selected configuration. Use multiple repetitions (for example 3–5), keep runner/resources and cache policy consistent and record tool versions, rule versions, advisory DB timestamp, image digest, commit, configuration and seed/reset procedure. Distinguish cold-cache/warm-cache timings. Record wall-clock pipeline duration and individual stage duration; parallel stage times cannot simply be summed into total time.

Summarize detection/false negatives by category, overlap/unique contributions, false positives on the clean baseline, gate decisions and actual blocked releases. False-positive-rate needs a meaningful negative denominator; with only positive variants and one clean baseline, report false-positive counts rather than inventing a population rate. Match detections to their location and vulnerability instance manually instead of trusting alert labels alone.

Use the CSV as an empty measurement template. No experimental results have been produced by this starter.
