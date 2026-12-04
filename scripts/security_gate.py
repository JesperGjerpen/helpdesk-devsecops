
#!/usr/bin/env python3
"""Evaluate DevSecOps scanner reports against experimental gate rules."""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


REPORTS = {
    "semgrep": "semgrep-results.json",
    "trivy_sca": "trivy-sca-results.json",
    "gitleaks": "gitleaks-results.json",
    "trivy_image": "trivy-image-results.json",
    "trivy_config": "trivy-config-results.json",
    "dast": "zap-results.json",
}
DEFAULT_SCANNERS = tuple(name for name in REPORTS if name != "dast")

BLOCKING = {
    "semgrep": {"ERROR", "HIGH", "CRITICAL"},
    "trivy_sca": {"CRITICAL"},
    "trivy_image": {"CRITICAL"},
    "trivy_config": {"CRITICAL"},
    "dast": {"HIGH"},
}

CONFIGURATIONS = {
    "C0": [],
    "C1": ["semgrep"],
    "C2": ["semgrep", "trivy_sca"],
    "C3": ["semgrep", "trivy_sca", "gitleaks"],
    "C4": ["semgrep", "trivy_sca", "gitleaks", "trivy_image", "trivy_config"],
    "C5": ["semgrep", "trivy_sca", "gitleaks", "trivy_image", "trivy_config", "dast"],
    "C6": ["semgrep", "trivy_sca", "gitleaks", "trivy_image", "trivy_config", "dast"],
}

CONFIGURATION_MODES = {
    "C0": "observe",
    "C1": "observe",
    "C2": "observe",
    "C3": "observe",
    "C4": "observe",
    "C5": "observe",
    "C6": "enforce",
}

DAST_RISKS = {
    "0": "INFORMATIONAL",
    "1": "LOW",
    "2": "MEDIUM",
    "3": "HIGH",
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


def normalize_origin(value):
    if not isinstance(value, str):
        raise ReportError("ZAP site name must be a string")
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ReportError(f"Invalid ZAP site name: {value}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ReportError(f"Invalid ZAP site name: {value}") from exc
    default_port = 80 if parsed.scheme == "http" else 443
    return parsed.scheme, parsed.hostname.lower(), port or default_port


def evaluate_dast(report, expected_target):
    if not isinstance(report, dict):
        raise ReportError("ZAP report must be a JSON object")

    sites = report.get("site")
    if not isinstance(sites, list) or not sites:
        raise ReportError("ZAP site array is missing or empty")

    expected_origin = normalize_origin(expected_target)
    finding_count = 0
    alert_count = 0
    risk_counts = {risk: 0 for risk in DAST_RISKS.values()}
    instance_counts = {risk: 0 for risk in DAST_RISKS.values()}
    blocking = []

    for site_index, site in enumerate(sites):
        if not isinstance(site, dict):
            raise ReportError(f"Invalid ZAP site {site_index}")
        site_name = site.get("@name")
        if normalize_origin(site_name) != expected_origin:
            raise ReportError(f"ZAP report contains out-of-scope site: {site_name}")

        alerts = site.get("alerts")
        if not isinstance(alerts, list):
            raise ReportError(f"ZAP alerts array is missing for site {site_name}")

        for alert_index, alert in enumerate(alerts):
            if not isinstance(alert, dict):
                raise ReportError(f"Invalid ZAP alert {alert_index}")

            risk_code = alert.get("riskcode")
            if isinstance(risk_code, bool) or not isinstance(
                risk_code, (str, int)
            ):
                raise ReportError("ZAP alert has no valid riskcode")
            risk = DAST_RISKS.get(str(risk_code))
            if risk is None:
                raise ReportError(f"Unknown ZAP riskcode: {risk_code}")

            instances = alert.get("instances")
            if not isinstance(instances, list) or not instances:
                raise ReportError("ZAP alert has no valid instances array")

            alert_count += 1
            risk_counts[risk] += 1
            finding_count += len(instances)
            instance_counts[risk] += len(instances)
            for instance_index, instance in enumerate(instances):
                if not isinstance(instance, dict):
                    raise ReportError(
                        f"Invalid ZAP instance {instance_index}"
                    )
                uri = instance.get("uri")
                if not isinstance(uri, str):
                    raise ReportError("ZAP instance has no URI")
                if normalize_origin(uri) != expected_origin:
                    raise ReportError(
                        f"ZAP alert instance is outside scan scope: {uri}"
                    )
                if risk in BLOCKING["dast"]:
                    blocking.append({
                        "id": (
                            alert.get("pluginid")
                            or alert.get("alertRef")
                            or "unknown"
                        ),
                        "severity": risk,
                        "target": uri,
                        "alert": (
                            alert.get("alert")
                            or alert.get("name")
                            or "unknown"
                        ),
                    })

    return finding_count, blocking, {
        "alerts": alert_count,
        "by_risk": risk_counts,
        "instances_by_risk": instance_counts,
    }


def evaluate_report(name, report, dast_target):
    if name == "semgrep":
        return evaluate_semgrep(report)

    if name == "gitleaks":
        return evaluate_gitleaks(report)

    if name in ("trivy_sca", "trivy_image"):
        return evaluate_trivy(report, "Vulnerabilities")

    if name == "trivy_config":
        return evaluate_trivy(report, "Misconfigurations")

    if name == "dast":
        return evaluate_dast(report, dast_target)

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
        default=None,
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
        "--configuration",
        choices=tuple(CONFIGURATIONS),
        default=None,
        help="Experimental C0-C6 configuration; controls required evidence and mode",
    )
    parser.add_argument(
        "--enabled-scanners",
        nargs="*",
        choices=tuple(REPORTS),
        default=None,
        help=(
            "Scanners required for this run; omitted uses the legacy scanner "
            "set without DAST unless an experimental configuration is given"
        ),
    )
    parser.add_argument(
        "--dast-target",
        default="http://web:8000",
        help="Expected ZAP site origin for out-of-scope report validation",
    )
    parser.add_argument(
        "--dast-execution-file",
        type=Path,
        default=None,
        help="JSON execution metadata emitted by the ZAP runner",
    )
    args = parser.parse_args()

    scanner_results = {}
    errors = []
    blocking_findings = []
    configuration = args.configuration
    expected_mode = (
        CONFIGURATION_MODES[configuration]
        if configuration is not None
        else None
    )
    if expected_mode and args.mode and args.mode != expected_mode:
        parser.error(
            f"{configuration} requires {expected_mode} mode, not {args.mode}"
        )
    mode = args.mode or expected_mode or "observe"
    expected_scanners = (
        set(CONFIGURATIONS[configuration])
        if configuration is not None
        else None
    )
    requested_scanners = (
        None if args.enabled_scanners is None else set(args.enabled_scanners)
    )
    if (
        expected_scanners is not None
        and requested_scanners is not None
        and requested_scanners != expected_scanners
    ):
        parser.error(
            f"{configuration} requires scanners "
            f"{', '.join(name for name in REPORTS if name in expected_scanners)}"
        )
    enabled_scanners = (
        expected_scanners
        if expected_scanners is not None
        else (
            set(DEFAULT_SCANNERS)
            if requested_scanners is None
            else requested_scanners
        )
    )
    job_statuses = None
    dast_execution = None
    dast_execution_errors = []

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

    dast_execution_path = args.dast_execution_file
    if dast_execution_path is None:
        dast_execution_path = args.reports_dir / "zap-execution.json"
    if "dast" in enabled_scanners:
        try:
            dast_execution = load_json(dast_execution_path)
            if not isinstance(dast_execution, dict):
                raise ReportError("ZAP execution metadata must be an object")
            if dast_execution.get("enabled") is not True:
                raise ReportError("ZAP execution metadata does not enable DAST")
            initialization_status = dast_execution.get(
                "container_initialization_status"
            )
            if (
                initialization_status is not None
                and initialization_status != "PASSED"
            ):
                raise ReportError(
                    "ZAP container initialization did not pass: "
                    f"{initialization_status}"
                )
            if dast_execution.get("status") in (
                "INITIALIZATION_FAILED",
                "INITIALIZATION_TIMEOUT",
            ):
                raise ReportError(
                    "ZAP container initialization did not pass before "
                    "Automation Framework validation"
                )
            if dast_execution.get("configuration_validation_status") != "PASSED":
                raise ReportError("ZAP Automation Framework config validation did not pass")
            if dast_execution.get("status") != "SUCCESS":
                raise ReportError(
                    "ZAP execution did not succeed: "
                    f"{dast_execution.get('status', 'unknown')}"
                )
            if dast_execution.get("exit_code") != 0:
                raise ReportError("ZAP execution exit code is not zero")
            if dast_execution.get("report_available") is not True:
                raise ReportError("ZAP report is unavailable")
            if dast_execution.get("auth_validation_status") != "PASSED":
                raise ReportError("ZAP authentication validation did not pass")
        except ReportError as exc:
            dast_execution_errors.append(str(exc))
            errors.append(f"dast: {exc}")

    for name, filename in REPORTS.items():
        if name not in enabled_scanners:
            scanner_results[name] = {
                "status": "NOT_RUN",
                "findings": None,
                "blocking_findings": None,
            }
            if name == "dast":
                scanner_results[name]["risk_counts"] = None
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
        if name == "dast":
            scanner_errors.extend(dast_execution_errors)

        path = args.reports_dir / filename
        count = None
        blocking = None
        details = None
        try:
            report = load_json(path)
            evaluated = evaluate_report(name, report, args.dast_target)
            if name == "dast":
                count, blocking, details = evaluated
            else:
                count, blocking = evaluated
        except ReportError as exc:
            scanner_errors.append(str(exc))

        if scanner_errors:
            result = {
                "status": "ERROR",
                "findings": count,
                "blocking_findings": (
                    None if blocking is None else len(blocking)
                ),
            }
            if name == "dast":
                result["risk_counts"] = (
                    None if details is None else details["by_risk"]
                )
                result["alerts"] = (
                    None if details is None else details["alerts"]
                )
                result["instances_by_risk"] = (
                    None if details is None else details["instances_by_risk"]
                )
            scanner_results[name] = result
            errors.extend(
                f"{name}: {scanner_error}"
                for scanner_error in scanner_errors
            )
        else:
            result = {
                "status": "OK",
                "findings": count,
                "blocking_findings": len(blocking),
            }
            if name == "dast":
                result["risk_counts"] = details["by_risk"]
                result["alerts"] = details["alerts"]
                result["instances_by_risk"] = details["instances_by_risk"]
            scanner_results[name] = result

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
    elif mode == "observe":
        release_allowed = True
    else:
        release_allowed = policy_decision == "ALLOW"

    decision = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "configuration": configuration,
        "enabled_scanners": [
            name for name in REPORTS if name in enabled_scanners
        ],
        "policy_decision": policy_decision,
        "release_allowed": release_allowed,
        "scanner_results": scanner_results,
        "blocking_findings": blocking_findings,
        "errors": errors,
        "dast_execution": (
            {
                "status": dast_execution.get("status"),
                "configuration_validation_status": dast_execution.get(
                    "configuration_validation_status"
                ),
                "auth_validation_status": dast_execution.get(
                    "auth_validation_status"
                ),
                "report_available": dast_execution.get("report_available"),
                "duration_seconds": dast_execution.get("duration_seconds"),
                "total_duration_seconds": dast_execution.get(
                    "total_duration_seconds"
                ),
                "time_limit_reached": dast_execution.get(
                    "time_limit_reached"
                ),
            }
            if "dast" in enabled_scanners and dast_execution is not None
            else None
        ),
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(decision, indent=2),
        encoding="utf-8",
    )

    print(f"Gate mode: {mode}")
    print(f"Policy decision: {policy_decision}")
    print(f"Release allowed: {release_allowed}")
    print(f"Blocking findings: {len(blocking_findings)}")
    print(f"Scanner errors: {len(errors)}")
    print(f"Decision saved to: {args.output}")

    if policy_decision == "ERROR":
        return 2

    if mode == "enforce" and policy_decision == "BLOCK":
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
