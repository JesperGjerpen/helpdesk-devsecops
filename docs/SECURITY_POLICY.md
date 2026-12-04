# DevSecOps Security Gate Policy

## 1. Purpose

This document defines the initial security gate policy used in the project *Design and Experimental Evaluation of a DevSecOps Platform for Secure Software Delivery*.

The security gate evaluates findings from automated security scanners and determines whether a software release candidate should be allowed or blocked.

The policy is an experimental configuration and may be evaluated against alternative thresholds.

## 2. Security controls

The platform uses the following security controls:

| Control | Tool | Scan type |
|---|---|---|
| SAST | Semgrep | Static application security testing |
| SCA | Trivy | Dependency vulnerability scanning |
| Secret scanning | Gitleaks | Secret detection in Git history |
| Container scanning | Trivy | Container image vulnerability scanning |
| Configuration scanning | Trivy | Infrastructure/configuration scanning |
| DAST | OWASP ZAP | Authenticated dynamic web application scanning |

## 3. Gate thresholds

### Semgrep SAST

- Block findings with severity `ERROR`, `HIGH` or `CRITICAL`.
- Report findings with severity `INFO`, `LOW`, `WARNING` or `MEDIUM` without blocking.

### Trivy SCA

- Block vulnerabilities classified as `CRITICAL`.
- Record all other severities without blocking.

### Gitleaks

- Block release when one or more secret findings exist.
- Use only synthetic credentials in controlled experiments.

### Trivy container image scanning

- Block image vulnerabilities classified as `CRITICAL`.
- Record lower-severity findings without blocking.

### Trivy configuration scanning

- Block misconfigurations classified as `CRITICAL`.
- Record lower-severity findings without blocking.

### OWASP ZAP DAST

- Block `HIGH` risk alerts.
- Record `MEDIUM`, `LOW` and `Informational` alerts without independently blocking.
- Interpret ZAP `traditional-json` `riskcode` values `3`, `2`, `1` and `0` as High, Medium, Low and Informational, respectively.
- Require a valid report for the expected in-scope Compose application origin, successful ZAP execution, and successful authentication validation against the protected ticket listing.
- An unauthenticated, incomplete or failed scan, missing report or invalid report is `ERROR`, never a clean scan.
- Vulnerability alerts do not determine the ZAP process exit status; the central gate evaluates the JSON evidence.

## 4. Scanner errors

The following conditions prevent a release from being approved:

- A required scanner report is missing.
- A report contains invalid JSON.
- A report has an unexpected or unsupported structure.
- Semgrep reports scan errors.
- A required scanner job fails or is cancelled.
- An expected scan produces no usable evidence.

Scanner execution failures must not be interpreted as zero vulnerabilities.

## 5. Gate execution modes

### Observe mode

The gate evaluates reports, records findings and calculates whether the defined policy would block the release.

Vulnerability-based blocking is not enforced in this mode.

Scanner errors remain execution failures.

### Enforce mode

The gate evaluates reports and blocks releases when:

- One or more findings exceed the configured thresholds.
- Required security evidence is missing or invalid.
- A required scanner fails.

## 6. Gate decisions

The gate produces one of three outcomes:

- `ALLOW`: All required reports are valid and no blocking findings are present.
- `BLOCK`: One or more valid findings exceed a blocking threshold.
- `ERROR`: Required scanning evidence is missing, invalid or incomplete.

For each run, a JSON decision report must be saved.

## 7. Experimental evaluation

The security gate will be evaluated for:

- Correctly blocked vulnerable release candidates.
- Correctly allowed release candidates.
- False blocking decisions.
- Vulnerable candidates incorrectly allowed.
- Decisions made when scanner execution fails.
- Additional pipeline execution overhead.

The experimental workflow uses the scanner set configured for each C0–C6 run:

| Configuration | Required reports | Gate mode | Simulated promotion |
|---|---|---|---|
| C0 | None | Observe | No |
| C1 | Semgrep | Observe | No |
| C2 | Semgrep, Trivy SCA | Observe | No |
| C3 | Semgrep, Trivy SCA, Gitleaks | Observe | No |
| C4 | Semgrep, Trivy SCA, Gitleaks, Trivy image, Trivy config | Observe | No |
| C5 | C4 reports plus authenticated ZAP DAST | Observe | No |
| C6 | Same reports and scanning settings as C5 | Enforce | Only if ALLOW |

An intentionally disabled scanner is recorded as `NOT_RUN`, not treated as an error. For enabled scanners, failed or skipped jobs and missing or invalid reports produce `ERROR`. C0–C5 calculate and record the policy result in observe mode; vulnerability findings do not enforce a block. C6 enforces the thresholds above. C5 and C6 use the same scanners and DAST settings; only the gate mode and promotion eligibility differ. For experimental Gitleaks runs, findings are returned in JSON with a successful scanner process status so the JSON report can be evaluated as policy `BLOCK` rather than scanner execution `ERROR`.

The existing ordinary `security.yml` workflow is unchanged and does not enable DAST; when that workflow uses the gate's legacy scanner defaults, DAST is recorded as `NOT_RUN`. The experiment workflow opts into DAST through the validated C5/C6 configuration mapping.

The exact set of required reports for each configuration must match the security controls enabled in that configuration.

## 8. Limitations

A release that passes the security gate is not necessarily free from vulnerabilities. The experiment workflow's promotion is simulated only: it is possible only for an approved C6 run after application checks pass, and it does not deploy to any environment. C0–C5 never promote. Experiment branches are never publicly deployed.

Detection depends on scanner coverage, rule configurations, vulnerability databases and the gate thresholds.

The initial policy is intended for controlled experimental evaluation, not as a complete production security policy.

## 9. Reproducibility

Every experimental run should record:

- Git commit SHA.
- Security policy version.
- Scanner versions and configurations.
- DAST enablement, execution/authentication status, pinned ZAP image digest and plan SHA-256.
- DAST duration, report availability, alerts by risk, configured time limits and incomplete-scan status.
- Required scanner reports.
- Gate mode and final decision.
- GitHub Actions run ID.
- Per-job and DAST execution time, plus end-to-end wall-clock workflow elapsed time. Do not sum parallel job durations.

Changes to gate thresholds must be documented and version-controlled.
