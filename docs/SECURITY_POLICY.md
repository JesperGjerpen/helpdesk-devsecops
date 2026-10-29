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

Configurations C0–C4 observe scanner findings without enforcing vulnerability-based blocking.

Configuration C5 enforces the security gate.

The exact set of required reports for each configuration must match the security controls enabled in that configuration.

## 8. Limitations

A release that passes the security gate is not necessarily free from vulnerabilities.

Detection depends on scanner coverage, rule configurations, vulnerability databases and the gate thresholds.

The initial policy is intended for controlled experimental evaluation, not as a complete production security policy.

## 9. Reproducibility

Every experimental run should record:

- Git commit SHA.
- Security policy version.
- Scanner versions and configurations.
- Required scanner reports.
- Gate mode and final decision.
- GitHub Actions run ID.
- Execution time.

Changes to gate thresholds must be documented and version-controlled.
