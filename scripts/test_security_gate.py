"""Tests for scanner selection and experimental security-gate decisions."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


GATE_SCRIPT = Path(__file__).with_name("security_gate.py")
CONFIGURATIONS = {
    "C0": [],
    "C1": ["semgrep"],
    "C2": ["semgrep", "trivy_sca"],
    "C3": ["semgrep", "trivy_sca", "gitleaks"],
    "C4": ["semgrep", "trivy_sca", "gitleaks", "trivy_image", "trivy_config"],
    "C5": [
        "semgrep", "trivy_sca", "gitleaks", "trivy_image",
        "trivy_config", "dast",
    ],
    "C6": [
        "semgrep", "trivy_sca", "gitleaks", "trivy_image",
        "trivy_config", "dast",
    ],
}
REPORTS = {
    "semgrep": ("semgrep-results.json", {"results": [], "errors": []}),
    "trivy_sca": ("trivy-sca-results.json", {"Results": []}),
    "gitleaks": ("gitleaks-results.json", []),
    "trivy_image": ("trivy-image-results.json", {"Results": []}),
    "trivy_config": ("trivy-config-results.json", {"Results": []}),
    "dast": (
        "zap-results.json",
        {"site": [{"@name": "http://web:8000", "alerts": []}]},
    ),
}
SUCCESSFUL_DAST_EXECUTION = {
    "enabled": True,
    "status": "SUCCESS",
    "exit_code": 0,
    "configuration_validation_status": "PASSED",
    "configuration_check_exit_code": 0,
    "auth_validation_status": "PASSED",
    "report_available": True,
    "duration_seconds": 4.2,
    "time_limit_reached": False,
}


class SecurityGateTests(unittest.TestCase):
    def run_gate(
        self, directory, enabled, statuses, mode=None, configuration=None
    ):
        reports_dir = directory / "reports"
        reports_dir.mkdir(exist_ok=True)
        status_path = directory / "scanner-job-statuses.json"
        status_path.write_text(json.dumps(statuses), encoding="utf-8")
        output_path = directory / "decision.json"

        command = [
            sys.executable,
            str(GATE_SCRIPT),
            "--reports-dir",
            str(reports_dir),
            "--job-status-file",
            str(status_path),
            "--output",
            str(output_path),
        ]
        if mode is not None:
            command.extend(["--mode", mode])
        if configuration is not None:
            command.extend(["--configuration", configuration])
        if enabled is not None:
            command.extend(["--enabled-scanners", *enabled])
        process = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
        )
        decision = json.loads(output_path.read_text(encoding="utf-8"))
        return process, decision, reports_dir

    def write_clean_reports(self, reports_dir, enabled):
        for scanner in enabled:
            filename, report = REPORTS[scanner]
            (reports_dir / filename).write_text(
                json.dumps(report),
                encoding="utf-8",
            )
            if scanner == "dast":
                (reports_dir / "zap-execution.json").write_text(
                    json.dumps(SUCCESSFUL_DAST_EXECUTION),
                    encoding="utf-8",
                )

    def write_dast_report(self, reports_dir, alerts):
        report = {"site": [{"@name": "http://web:8000", "alerts": alerts}]}
        (reports_dir / "zap-results.json").write_text(
            json.dumps(report),
            encoding="utf-8",
        )

    def dast_alert(self, riskcode, pluginid="10021", uri="http://web:8000/"):
        return {
            "pluginid": pluginid,
            "alert": f"Risk {riskcode}",
            "riskcode": str(riskcode),
            "instances": [{"uri": uri, "method": "GET", "param": ""}],
            "count": "1",
        }

    def write_dast_execution(self, reports_dir, execution=None):
        (reports_dir / "zap-execution.json").write_text(
            json.dumps(execution or SUCCESSFUL_DAST_EXECUTION),
            encoding="utf-8",
        )

    def statuses_for(self, enabled):
        return {
            scanner: "success" if scanner in enabled else "not_run"
            for scanner in REPORTS
        }

    def test_each_configuration_marks_only_selected_scanners_as_run(self):
        for configuration, enabled in CONFIGURATIONS.items():
            with self.subTest(configuration=configuration):
                with tempfile.TemporaryDirectory() as temp_dir:
                    directory = Path(temp_dir)
                    reports_dir = directory / "reports"
                    reports_dir.mkdir()
                    self.write_clean_reports(reports_dir, enabled)

                    process, decision, _ = self.run_gate(
                        directory,
                        enabled,
                        self.statuses_for(enabled),
                        configuration=configuration,
                    )

                    self.assertEqual(process.returncode, 0)
                    self.assertEqual(decision["policy_decision"], "ALLOW")
                    self.assertEqual(decision["enabled_scanners"], enabled)
                    self.assertEqual(
                        decision["mode"],
                        "enforce" if configuration == "C6" else "observe",
                    )
                    for scanner in REPORTS:
                        expected = "OK" if scanner in enabled else "NOT_RUN"
                        self.assertEqual(
                            decision["scanner_results"][scanner]["status"],
                            expected,
                        )

    def test_existing_security_workflow_default_does_not_require_dast(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_clean_reports(reports_dir, list(REPORTS)[:-1])
            process, decision, _ = self.run_gate(
                directory,
                None,
                {
                    "semgrep": "success",
                    "trivy-sca": "success",
                    "gitleaks": "success",
                    "trivy_image": "success",
                    "trivy_config": "success",
                },
            )

        self.assertEqual(process.returncode, 0)
        self.assertEqual(decision["policy_decision"], "ALLOW")
        self.assertTrue(all(
            result["status"] == "OK"
            for name, result in decision["scanner_results"].items()
            if name != "dast"
        ))
        self.assertEqual(
            decision["scanner_results"]["dast"]["status"], "NOT_RUN"
        )

    def test_dast_report_with_no_alerts_is_valid(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_clean_reports(reports_dir, ["dast"])
            process, decision, _ = self.run_gate(
                directory, ["dast"], {"dast": "success"}
            )

        self.assertEqual(process.returncode, 0)
        self.assertEqual(decision["policy_decision"], "ALLOW")
        self.assertEqual(decision["scanner_results"]["dast"]["findings"], 0)
        self.assertEqual(
            decision["scanner_results"]["dast"]["risk_counts"],
            {
                "INFORMATIONAL": 0,
                "LOW": 0,
                "MEDIUM": 0,
                "HIGH": 0,
            },
        )

    def test_dast_records_informational_low_and_medium_findings_without_blocking(self):
        cases = ((0, "INFORMATIONAL"), (1, "LOW"), (2, "MEDIUM"))
        for riskcode, risk in cases:
            with self.subTest(risk=risk), tempfile.TemporaryDirectory() as temp_dir:
                directory = Path(temp_dir)
                reports_dir = directory / "reports"
                reports_dir.mkdir()
                self.write_dast_execution(reports_dir)
                self.write_dast_report(
                    reports_dir, [self.dast_alert(riskcode)]
                )
                process, decision, _ = self.run_gate(
                    directory, ["dast"], {"dast": "success"}
                )

            self.assertEqual(process.returncode, 0)
            self.assertEqual(decision["policy_decision"], "ALLOW")
            self.assertEqual(
                decision["scanner_results"]["dast"]["risk_counts"][risk], 1
            )
            self.assertEqual(decision["blocking_findings"], [])

    def test_dast_high_finding_blocks_in_enforce_mode(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_dast_execution(reports_dir)
            self.write_dast_report(reports_dir, [self.dast_alert(3)])
            process, decision, _ = self.run_gate(
                directory, ["dast"], {"dast": "success"}, mode="enforce"
            )

        self.assertEqual(process.returncode, 1)
        self.assertEqual(decision["policy_decision"], "BLOCK")
        self.assertEqual(
            decision["scanner_results"]["dast"]["risk_counts"]["HIGH"], 1
        )
        self.assertEqual(len(decision["blocking_findings"]), 1)

    def test_dast_report_counts_multiple_risk_classifications(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_dast_execution(reports_dir)
            self.write_dast_report(
                reports_dir,
                [
                    self.dast_alert(0, "info"),
                    self.dast_alert(1, "low"),
                    self.dast_alert(2, "medium"),
                    self.dast_alert(3, "high"),
                ],
            )
            process, decision, _ = self.run_gate(
                directory, ["dast"], {"dast": "success"}
            )

        self.assertEqual(process.returncode, 0)
        self.assertEqual(decision["policy_decision"], "BLOCK")
        self.assertEqual(
            decision["scanner_results"]["dast"]["risk_counts"],
            {"INFORMATIONAL": 1, "LOW": 1, "MEDIUM": 1, "HIGH": 1},
        )
        self.assertEqual(len(decision["blocking_findings"]), 1)

    def test_missing_dast_report_is_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_dast_execution(reports_dir)
            process, decision, _ = self.run_gate(
                directory, ["dast"], {"dast": "success"}
            )

        self.assertEqual(process.returncode, 2)
        self.assertEqual(decision["policy_decision"], "ERROR")
        self.assertEqual(decision["scanner_results"]["dast"]["status"], "ERROR")

    def test_invalid_dast_json_is_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_dast_execution(reports_dir)
            (reports_dir / "zap-results.json").write_text(
                "{invalid json", encoding="utf-8"
            )
            process, decision, _ = self.run_gate(
                directory, ["dast"], {"dast": "success"}
            )

        self.assertEqual(process.returncode, 2)
        self.assertEqual(decision["policy_decision"], "ERROR")

    def test_structurally_invalid_or_out_of_scope_dast_report_is_error(self):
        invalid_reports = (
            {"site": []},
            {"site": [{"@name": "http://web:8000"}]},
            {
                "site": [{
                    "@name": "http://web:8000",
                    "alerts": [self.dast_alert(7)],
                }]
            },
            {
                "site": [{
                    "@name": "http://web:8000",
                    "alerts": [{
                        **self.dast_alert(1),
                        "instances": [{"uri": "https://example.com/"}],
                    }],
                }]
            },
            {
                "site": [{
                    "@name": "http://web:8000",
                    "alerts": [{
                        **self.dast_alert(1),
                        "instances": ["invalid instance"],
                    }],
                }]
            },
            {
                "site": [{
                    "@name": "https://example.com",
                    "alerts": [],
                }]
            },
        )
        for report in invalid_reports:
            with self.subTest(report=report), tempfile.TemporaryDirectory() as temp_dir:
                directory = Path(temp_dir)
                reports_dir = directory / "reports"
                reports_dir.mkdir()
                self.write_dast_execution(reports_dir)
                (reports_dir / "zap-results.json").write_text(
                    json.dumps(report), encoding="utf-8"
                )
                process, decision, _ = self.run_gate(
                    directory, ["dast"], {"dast": "success"}
                )

            self.assertEqual(process.returncode, 2)
            self.assertEqual(decision["policy_decision"], "ERROR")

    def test_failed_or_unauthenticated_dast_execution_is_error(self):
        failed_execution = {
            **SUCCESSFUL_DAST_EXECUTION,
            "status": "FAILED",
            "exit_code": 1,
            "auth_validation_status": "NOT_CONFIRMED",
        }
        for execution in (
            failed_execution,
            {**SUCCESSFUL_DAST_EXECUTION, "auth_validation_status": "FAILED"},
        ):
            with self.subTest(execution=execution), tempfile.TemporaryDirectory() as temp_dir:
                directory = Path(temp_dir)
                reports_dir = directory / "reports"
                reports_dir.mkdir()
                self.write_dast_execution(reports_dir, execution)
                (reports_dir / "zap-results.json").write_text(
                    json.dumps(REPORTS["dast"][1]), encoding="utf-8"
                )
                process, decision, _ = self.run_gate(
                    directory, ["dast"], {"dast": "success"}
                )

            self.assertEqual(process.returncode, 2)
            self.assertEqual(decision["policy_decision"], "ERROR")
            self.assertEqual(decision["scanner_results"]["dast"]["status"], "ERROR")

    def test_initialization_failure_is_distinguished_from_plan_validation(self):
        failed_execution = {
            **SUCCESSFUL_DAST_EXECUTION,
            "status": "INITIALIZATION_FAILED",
            "exit_code": 1,
            "container_initialization_status": "FAILED",
            "configuration_validation_status": "NOT_RUN",
            "configuration_validation_started": False,
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_dast_execution(reports_dir, failed_execution)
            (reports_dir / "zap-results.json").write_text(
                json.dumps(REPORTS["dast"][1]), encoding="utf-8"
            )
            process, decision, _ = self.run_gate(
                directory, ["dast"], {"dast": "failure"}
            )

        self.assertEqual(process.returncode, 2)
        self.assertEqual(decision["policy_decision"], "ERROR")
        self.assertTrue(any(
            "container initialization" in error.lower()
            for error in decision["errors"]
        ))
        self.assertFalse(any(
            "framework config validation" in error.lower()
            for error in decision["errors"]
        ))

    def test_disabled_dast_is_not_run(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            process, decision, _ = self.run_gate(
                Path(temp_dir), [], {"dast": "not_run"}
            )

        self.assertEqual(process.returncode, 0)
        self.assertEqual(decision["scanner_results"]["dast"]["status"], "NOT_RUN")
        self.assertIsNone(decision["dast_execution"])

    def test_high_dast_finding_is_observed_without_enforcing_block(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_dast_execution(reports_dir)
            self.write_dast_report(reports_dir, [self.dast_alert(3)])
            process, decision, _ = self.run_gate(
                directory, ["dast"], {"dast": "success"}, mode="observe"
            )

        self.assertEqual(process.returncode, 0)
        self.assertEqual(decision["policy_decision"], "BLOCK")
        self.assertTrue(decision["release_allowed"])

    def test_dast_and_other_scanner_findings_are_combined(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            enabled = ["semgrep", "dast"]
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_clean_reports(reports_dir, enabled)
            (reports_dir / "semgrep-results.json").write_text(
                json.dumps({
                    "results": [{
                        "check_id": "test.rule",
                        "path": "app.py",
                        "extra": {"severity": "HIGH"},
                    }],
                    "errors": [],
                }),
                encoding="utf-8",
            )
            self.write_dast_report(reports_dir, [self.dast_alert(3)])
            process, decision, _ = self.run_gate(
                directory, enabled, self.statuses_for(enabled)
            )

        self.assertEqual(process.returncode, 0)
        self.assertEqual(decision["policy_decision"], "BLOCK")
        self.assertEqual(
            {finding["scanner"] for finding in decision["blocking_findings"]},
            {"semgrep", "dast"},
        )

    def test_c5_observes_and_c6_enforces_identical_scanners(self):
        decisions = {}
        for configuration in ("C5", "C6"):
            with self.subTest(configuration=configuration), tempfile.TemporaryDirectory() as temp_dir:
                directory = Path(temp_dir)
                enabled = CONFIGURATIONS[configuration]
                reports_dir = directory / "reports"
                reports_dir.mkdir()
                self.write_clean_reports(reports_dir, enabled)
                self.write_dast_report(reports_dir, [self.dast_alert(3)])
                process, decisions[configuration], _ = self.run_gate(
                    directory,
                    None,
                    self.statuses_for(enabled),
                    configuration=configuration,
                )

            self.assertEqual(process.returncode, 0 if configuration == "C5" else 1)

        self.assertEqual(
            decisions["C5"]["enabled_scanners"],
            decisions["C6"]["enabled_scanners"],
        )
        self.assertEqual(decisions["C5"]["mode"], "observe")
        self.assertTrue(decisions["C5"]["release_allowed"])
        self.assertEqual(decisions["C6"]["mode"], "enforce")
        self.assertFalse(decisions["C6"]["release_allowed"])

    def test_c6_invalid_required_evidence_prevents_promotion(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            enabled = CONFIGURATIONS["C6"]
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_clean_reports(reports_dir, enabled)
            (reports_dir / "zap-results.json").write_text(
                "not json", encoding="utf-8"
            )
            process, decision, _ = self.run_gate(
                directory,
                None,
                self.statuses_for(enabled),
                configuration="C6",
            )

        self.assertEqual(process.returncode, 2)
        self.assertEqual(decision["policy_decision"], "ERROR")
        self.assertFalse(decision["release_allowed"])

    def test_configuration_rejects_mismatched_mode_or_scanners(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            status_path = directory / "scanner-job-statuses.json"
            status_path.write_text("{}", encoding="utf-8")
            for arguments in (
                ["--configuration", "C5", "--mode", "enforce"],
                ["--configuration", "C6", "--mode", "observe"],
                ["--configuration", "C5", "--enabled-scanners", "semgrep"],
            ):
                process = subprocess.run(
                    [
                        sys.executable,
                        str(GATE_SCRIPT),
                        "--reports-dir",
                        str(reports_dir),
                        "--job-status-file",
                        str(status_path),
                        "--output",
                        str(directory / "decision.json"),
                        *arguments,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                with self.subTest(arguments=arguments):
                    self.assertEqual(process.returncode, 2)

    def test_missing_enabled_report_is_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            process, decision, _ = self.run_gate(
                Path(temp_dir),
                ["semgrep"],
                self.statuses_for(["semgrep"]),
            )

        self.assertEqual(process.returncode, 2)
        self.assertEqual(decision["policy_decision"], "ERROR")
        self.assertEqual(decision["scanner_results"]["semgrep"]["status"], "ERROR")

    def test_invalid_enabled_report_is_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            process, decision, reports_dir = self.run_gate(
                directory,
                ["semgrep"],
                self.statuses_for(["semgrep"]),
            )
            (reports_dir / "semgrep-results.json").write_text(
                '{"results": "not-an-array", "errors": []}',
                encoding="utf-8",
            )
            process = subprocess.run(
                [
                    sys.executable,
                    str(GATE_SCRIPT),
                    "--reports-dir",
                    str(reports_dir),
                    "--job-status-file",
                    str(directory / "scanner-job-statuses.json"),
                    "--output",
                    str(directory / "decision.json"),
                    "--enabled-scanners",
                    "semgrep",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            decision = json.loads(
                (directory / "decision.json").read_text(encoding="utf-8")
            )

        self.assertEqual(process.returncode, 2)
        self.assertEqual(decision["policy_decision"], "ERROR")

    def test_failed_or_skipped_scanner_is_error_and_findings_are_preserved(self):
        finding_report = {
            "results": [
                {
                    "check_id": "test.rule",
                    "path": "app.py",
                    "extra": {"severity": "HIGH"},
                }
            ],
            "errors": [],
        }
        for status in ("failure", "skipped"):
            with self.subTest(status=status):
                with tempfile.TemporaryDirectory() as temp_dir:
                    directory = Path(temp_dir)
                    process, decision, reports_dir = self.run_gate(
                        directory,
                        ["semgrep"],
                        {"semgrep": status},
                    )
                    (reports_dir / "semgrep-results.json").write_text(
                        json.dumps(finding_report),
                        encoding="utf-8",
                    )
                    process = subprocess.run(
                        [
                            sys.executable,
                            str(GATE_SCRIPT),
                            "--reports-dir",
                            str(reports_dir),
                            "--job-status-file",
                            str(directory / "scanner-job-statuses.json"),
                            "--output",
                            str(directory / "decision.json"),
                            "--enabled-scanners",
                            "semgrep",
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    decision = json.loads(
                        (directory / "decision.json").read_text(
                            encoding="utf-8"
                        )
                    )

                self.assertEqual(process.returncode, 2)
                self.assertEqual(decision["policy_decision"], "ERROR")
                self.assertEqual(
                    decision["scanner_results"]["semgrep"]["findings"],
                    1,
                )
                self.assertEqual(len(decision["blocking_findings"]), 1)

    def test_allow_block_and_error_release_decisions(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            process, allowed, reports_dir = self.run_gate(
                directory,
                ["semgrep"],
                {"semgrep": "success"},
                mode="enforce",
            )
            self.write_clean_reports(reports_dir, ["semgrep"])
            process = subprocess.run(
                [
                    sys.executable,
                    str(GATE_SCRIPT),
                    "--reports-dir",
                    str(reports_dir),
                    "--job-status-file",
                    str(directory / "scanner-job-statuses.json"),
                    "--mode",
                    "enforce",
                    "--output",
                    str(directory / "decision.json"),
                    "--enabled-scanners",
                    "semgrep",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            allowed = json.loads(
                (directory / "decision.json").read_text(encoding="utf-8")
            )
            self.assertEqual(process.returncode, 0)
            self.assertEqual(allowed["policy_decision"], "ALLOW")
            self.assertTrue(allowed["release_allowed"])

            blocking_report = {
                "results": [
                    {
                        "check_id": "test.rule",
                        "path": "app.py",
                        "extra": {"severity": "CRITICAL"},
                    }
                ],
                "errors": [],
            }
            (reports_dir / "semgrep-results.json").write_text(
                json.dumps(blocking_report),
                encoding="utf-8",
            )
            process = subprocess.run(
                [
                    sys.executable,
                    str(GATE_SCRIPT),
                    "--reports-dir",
                    str(reports_dir),
                    "--job-status-file",
                    str(directory / "scanner-job-statuses.json"),
                    "--mode",
                    "enforce",
                    "--output",
                    str(directory / "decision.json"),
                    "--enabled-scanners",
                    "semgrep",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            blocked = json.loads(
                (directory / "decision.json").read_text(encoding="utf-8")
            )
            self.assertEqual(process.returncode, 1)
            self.assertEqual(blocked["policy_decision"], "BLOCK")
            self.assertFalse(blocked["release_allowed"])
            self.assertEqual(len(blocked["blocking_findings"]), 1)

            process, errored, _ = self.run_gate(
                directory,
                ["semgrep"],
                {"semgrep": "failure"},
            )

        self.assertEqual(process.returncode, 2)
        self.assertEqual(errored["policy_decision"], "ERROR")
        self.assertFalse(errored["release_allowed"])

    def test_observe_mode_records_block_without_enforcing_it(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            process, decision, reports_dir = self.run_gate(
                directory,
                ["semgrep"],
                {"semgrep": "success"},
            )
            (reports_dir / "semgrep-results.json").write_text(
                json.dumps({
                    "results": [{
                        "check_id": "test.rule",
                        "path": "app.py",
                        "extra": {"severity": "HIGH"},
                    }],
                    "errors": [],
                }),
                encoding="utf-8",
            )
            process = subprocess.run(
                [
                    sys.executable,
                    str(GATE_SCRIPT),
                    "--reports-dir",
                    str(reports_dir),
                    "--job-status-file",
                    str(directory / "scanner-job-statuses.json"),
                    "--mode",
                    "observe",
                    "--output",
                    str(directory / "decision.json"),
                    "--enabled-scanners",
                    "semgrep",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            decision = json.loads(
                (directory / "decision.json").read_text(encoding="utf-8")
            )

        self.assertEqual(process.returncode, 0)
        self.assertEqual(decision["policy_decision"], "BLOCK")
        self.assertTrue(decision["release_allowed"])


if __name__ == "__main__":
    unittest.main()
