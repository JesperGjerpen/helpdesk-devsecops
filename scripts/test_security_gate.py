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
    "C4": ["semgrep", "trivy_sca", "gitleaks", "trivy_image"],
    "C5": ["semgrep", "trivy_sca", "gitleaks", "trivy_image"],
}
REPORTS = {
    "semgrep": ("semgrep-results.json", {"results": [], "errors": []}),
    "trivy_sca": ("trivy-sca-results.json", {"Results": []}),
    "gitleaks": ("gitleaks-results.json", []),
    "trivy_image": ("trivy-image-results.json", {"Results": []}),
    "trivy_config": ("trivy-config-results.json", {"Results": []}),
}


class SecurityGateTests(unittest.TestCase):
    def run_gate(self, directory, enabled, statuses, mode="observe"):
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
            "--mode",
            mode,
            "--output",
            str(output_path),
        ]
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
                        mode="enforce" if configuration == "C5" else "observe",
                    )

                    self.assertEqual(process.returncode, 0)
                    self.assertEqual(decision["policy_decision"], "ALLOW")
                    self.assertEqual(decision["enabled_scanners"], enabled)
                    for scanner in REPORTS:
                        expected = "OK" if scanner in enabled else "NOT_RUN"
                        self.assertEqual(
                            decision["scanner_results"][scanner]["status"],
                            expected,
                        )

    def test_existing_workflow_defaults_to_all_supported_scanners(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            reports_dir = directory / "reports"
            reports_dir.mkdir()
            self.write_clean_reports(reports_dir, list(REPORTS))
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
            for result in decision["scanner_results"].values()
        ))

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
