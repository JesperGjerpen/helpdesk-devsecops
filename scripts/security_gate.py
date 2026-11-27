
#!/usr/bin/env python3
"""Evaluate DevSecOps scanner reports against experimental gate rules."""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


REPORTS = {
    "semgrep": "semgrep-results.json",
    "trivy_sca": "trivy-sca-results.json",
    "gitleaks": "gitleaks-results.json",
    "trivy_image": "trivy-image-results.json",
    "trivy_config": "trivy-config-results.json",
}

BLOCKING = {
    "semgrep": {"ERROR", "HIGH", "CRITICAL"},
    "trivy_sca": {"CRITICAL"},
    "trivy_image": {"CRITICAL"},
    "trivy_config": {"CRITICAL"},
}

SEMGREP_SEVERITIES = {
    "INFO", "LOW", "WARNING", "MEDIUM",
    "ERROR", "HIGH", "CRITICAL",
}

TRIVY_SEVERITIES = {
    "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL",
}


class ReportError(Exception):
    """Raised when a scanner report is missing or invalid."""


def load_json(path):
    if not path.is_file():
        raise ReportError(f"Missing report: {path}")

    try:
        with path.open("r", encoding="utf-8-sig") as file:
            return json.load(file)
    except (OSError, ValueError) as exc:
        raise ReportError(f"Cannot read {path}: {exc}") from exc


def evaluate_semgrep(report):
    if not isinstance(report, dict):
        raise ReportError("Semgrep report must be an object")

    findings = report.get("results")
    errors = report.get("errors")

    if not isinstance(findings, list):
        raise ReportError("Semgrep results array is missing")
    if not isinstance(errors, list):
        raise ReportError("Semgrep errors array is missing")
    if errors:
        raise ReportError(
            f"Semgrep reported {len(errors)} scan error(s)"
        )

    blocking = []

    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise ReportError(f"Invalid Semgrep finding {index}")

        extra = finding.get("extra")
        if not isinstance(extra, dict):
            raise ReportError("Semgrep finding has no extra object")

        severity = extra.get("severity")
        if not isinstance(severity, str):
            raise ReportError("Semgrep finding has no severity")

        severity = severity.upper()

        if severity not in SEMGREP_SEVERITIES:
            raise ReportError(f"Unknown Semgrep severity: {severity}")

        if severity in BLOCKING["semgrep"]:
            blocking.append({
                "id": finding.get("check_id", "unknown"),
                "severity": severity,
                "target": finding.get("path", "unknown"),
            })

    return len(findings), blocking


def evaluate_trivy(report, finding_type):
    if not isinstance(report, dict):
        raise ReportError("Trivy report must be an object")

    results = report.get("Results")
    if not isinstance(results, list):
        raise ReportError("Trivy Results array is missing")

    count = 0
    blocking = []

    for result in results:
        if not isinstance(result, dict):
            raise ReportError("Invalid Trivy result")

        if finding_type not in result:
            # Some scanned targets have no findings of this type.
            continue

        findings = result[finding_type]
        if not isinstance(findings, list):
            raise ReportError(f"Invalid Trivy {finding_type}")

        for finding in findings:
            if not isinstance(finding, dict):
                raise ReportError("Invalid Trivy finding")

            severity = finding.get("Severity")
            if not isinstance(severity, str):
                raise ReportError("Trivy finding has no severity")

            severity = severity.upper()

            if severity not in TRIVY_SEVERITIES:
                raise ReportError(
                    f"Unknown Trivy severity: {severity}"
                )

            count += 1

            if severity == "CRITICAL":
                blocking.append({
                    "id": (
                        finding.get("VulnerabilityID")
                        or finding.get("ID")
                        or "unknown"
                    ),
                    "severity": severity,
                    "target": result.get("Target", "unknown"),
                })

    return count, blocking


def evaluate_gitleaks(report):
    if not isinstance(report, list):
        raise ReportError("Gitleaks report must be a JSON list")

    blocking = []

    for finding in report:
        if not isinstance(finding, dict):
            raise ReportError("Invalid Gitleaks finding")

        # Do not copy any secret values into the gate report.
        blocking.append({
            "id": finding.get("RuleID", "secret"),
            "severity": "SECRET",
            "target": finding.get("File", "unknown"),
        })

    return len(report), blocking


def evaluate_report(name, report):
    if name == "semgrep":
        return evaluate_semgrep(report)

    if name == "gitleaks":
        return evaluate_gitleaks(report)

    if name in ("trivy_sca", "trivy_image"):
        return evaluate_trivy(report, "Vulnerabilities")

    if name == "trivy_config":
        return evaluate_trivy(report, "Misconfigurations")

    raise ReportError(f"Unsupported scanner: {name}")


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate security scan reports"
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        required=True,
        help="Directory containing scanner JSON reports",
    )
    parser.add_argument(
        "--mode",
        choices=["observe", "enforce"],
        default="observe",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("gate-decision.json"),
    )
    parser.add_argument(
        "--job-status-file",
        type=Path,
        default=None,
        help="Optional JSON file containing required scanner job statuses",
    )
    parser.add_argument(
        "--enabled-scanners",
        nargs="*",
        choices=tuple(REPORTS),
        default=None,
        help=(
            "Scanners required for this run; omitted means all supported "
            "scanners are required"
        ),
    )
    args = parser.parse_args()

    scanner_results = {}
    errors = []
    blocking_findings = []
    enabled_scanners = (
        set(REPORTS)
        if args.enabled_scanners is None
        else set(args.enabled_scanners)
    )
    job_statuses = None

    if args.job_status_file is not None:
        try:
            raw_statuses = load_json(args.job_status_file)
            if not isinstance(raw_statuses, dict):
                raise ReportError("Job statuses must be a JSON object")
            job_statuses = {
                str(job_name).replace("-", "_"): status
                for job_name, status in raw_statuses.items()
            }
        except ReportError as exc:
            errors.append(f"GitHub job status validation: {exc}")

    for name, filename in REPORTS.items():
        if name not in enabled_scanners:
            scanner_results[name] = {
                "status": "NOT_RUN",
                "findings": None,
                "blocking_findings": None,
            }
            continue

        scanner_errors = []
        if args.job_status_file is not None:
            status = (
                None if job_statuses is None
                else job_statuses.get(name)
            )
            if status is None:
                scanner_errors.append("Missing scanner job status")
            elif status != "success":
                scanner_errors.append(
                    f"Scanner job did not succeed: {status}"
                )

        path = args.reports_dir / filename
        count = None
        blocking = None
        try:
            report = load_json(path)
            count, blocking = evaluate_report(name, report)
        except ReportError as exc:
            scanner_errors.append(str(exc))

        if scanner_errors:
            scanner_results[name] = {
                "status": "ERROR",
                "findings": count,
                "blocking_findings": (
                    None if blocking is None else len(blocking)
                ),
            }
            errors.extend(
                f"{name}: {scanner_error}"
                for scanner_error in scanner_errors
            )
        else:
            scanner_results[name] = {
                "status": "OK",
                "findings": count,
                "blocking_findings": len(blocking),
            }

        if blocking is not None:
            for finding in blocking:
                blocking_findings.append({
                    "scanner": name,
                    **finding,
                })

    if errors:
        policy_decision = "ERROR"
    elif blocking_findings:
        policy_decision = "BLOCK"
    else:
        policy_decision = "ALLOW"

    if policy_decision == "ERROR":
        release_allowed = False
    elif args.mode == "observe":
        release_allowed = True
    else:
        release_allowed = policy_decision == "ALLOW"

    decision = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
        "enabled_scanners": [
            name for name in REPORTS if name in enabled_scanners
        ],
        "policy_decision": policy_decision,
        "release_allowed": release_allowed,
        "scanner_results": scanner_results,
        "blocking_findings": blocking_findings,
        "errors": errors,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(decision, indent=2),
        encoding="utf-8",
    )

    print(f"Gate mode: {args.mode}")
    print(f"Policy decision: {policy_decision}")
    print(f"Release allowed: {release_allowed}")
    print(f"Blocking findings: {len(blocking_findings)}")
    print(f"Scanner errors: {len(errors)}")
    print(f"Decision saved to: {args.output}")

    if policy_decision == "ERROR":
        return 2

    if args.mode == "enforce" and policy_decision == "BLOCK":
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
