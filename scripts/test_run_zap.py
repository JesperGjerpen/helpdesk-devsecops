"""Tests for ZAP artifact sanitization."""

import unittest
from unittest.mock import patch
from subprocess import CompletedProcess
from pathlib import Path
from tempfile import TemporaryDirectory

import run_zap
from run_zap import redact_report_value


class ZapArtifactSanitizationTests(unittest.TestCase):
    def test_container_preflight_accepts_matching_writable_homes(self):
        output = "\n".join((
            "ZAP_PREFLIGHT_UID=1001",
            "ZAP_PREFLIGHT_GID=123",
            "ZAP_PREFLIGHT_HOME=/home/zap/.ZAP",
            "ZAP_PREFLIGHT_JAVA_USER_HOME=/home/zap/.ZAP",
            "ZAP_PREFLIGHT_ZAP_HOME_WRITABLE=true",
            "ZAP_PREFLIGHT_OUTPUT_WRITABLE=true",
            "ZAP_PREFLIGHT_CONFIG_READABLE=true",
            "ZAP_PREFLIGHT_JAVA_GECKO_DRIVER=/opt/zap-drivers/geckodriver",
            "ZAP_PREFLIGHT_GECKODRIVER_EXECUTABLE=true",
        ))

        details = run_zap.parse_container_preflight(output)

        self.assertEqual(details["container_uid"], 1001)
        self.assertEqual(details["container_gid"], 123)
        self.assertTrue(
            run_zap.container_preflight_passed(0, False, details)
        )

    def test_container_preflight_rejects_unmapped_java_home(self):
        output = "\n".join((
            "ZAP_PREFLIGHT_UID=1001",
            "ZAP_PREFLIGHT_GID=123",
            "ZAP_PREFLIGHT_HOME=/home/zap/.ZAP",
            "ZAP_PREFLIGHT_JAVA_USER_HOME=?",
            "ZAP_PREFLIGHT_ZAP_HOME_WRITABLE=true",
            "ZAP_PREFLIGHT_OUTPUT_WRITABLE=true",
            "ZAP_PREFLIGHT_CONFIG_READABLE=true",
            "ZAP_PREFLIGHT_JAVA_GECKO_DRIVER=/opt/zap-drivers/geckodriver",
            "ZAP_PREFLIGHT_GECKODRIVER_EXECUTABLE=true",
        ))

        details = run_zap.parse_container_preflight(output)

        self.assertFalse(
            run_zap.container_preflight_passed(0, False, details)
        )

    def test_container_preflight_rejects_unusable_driver_or_root(self):
        details = {
            "container_uid": 1001, "container_gid": 123,
            "home_directory": run_zap.ZAP_HOME,
            "java_user_home": run_zap.ZAP_HOME,
            "zap_home_writable": True,
            "output_directory_writable": True,
            "automation_config_readable": True,
            "java_gecko_driver": run_zap.GECKODRIVER,
            "geckodriver_executable": True,
        }
        self.assertTrue(run_zap.container_preflight_passed(0, False, details))
        for field, value in (("geckodriver_executable", False),
                             ("java_gecko_driver", None), ("container_uid", 0)):
            with self.subTest(field=field):
                self.assertFalse(run_zap.container_preflight_passed(
                    0, False, dict(details, **{field: value})
                ))

    @patch("run_zap.subprocess.run")
    def test_inspect_zap_image_id(self, run):
        image_id = "sha256:" + "a" * 64
        run.return_value = CompletedProcess([], 0, image_id + "\n", "")
        self.assertEqual(run_zap.inspect_zap_image_id({}), image_id)
        self.assertEqual(run.call_args.args[0][-1], run_zap.ZAP_IMAGE)
        run.return_value = CompletedProcess([], 1, "", "No such image")
        with self.assertRaises(ValueError):
            run_zap.inspect_zap_image_id({})
        run.return_value = CompletedProcess([], 0, "not-an-image-id", "")
        with self.assertRaises(ValueError):
            run_zap.inspect_zap_image_id({})

    def test_redacts_credentials_tokens_and_authentication_headers(self):
        report = {
            "site": [{
                "alerts": [{
                    "instances": [{
                        "requestHeader": (
                            "POST /login/ HTTP/1.1\r\n"
                            "Cookie: sessionid=session-secret\r\n"
                            "Authorization: Bearer auth-secret"
                        ),
                        "requestBody": (
                            "password=demo-secret&"
                            "csrfmiddlewaretoken=csrf-secret"
                        ),
                        "cookie": "session-secret",
                    }]
                }]
            }]
        }

        sanitized = redact_report_value(report, "demo-secret")
        serialized = str(sanitized)

        for secret in (
            "session-secret",
            "auth-secret",
            "demo-secret",
            "csrf-secret",
        ):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, serialized)
        self.assertIn("Cookie: [REDACTED]", serialized)
        self.assertIn("Authorization: [REDACTED]", serialized)

    def test_runtime_config_renders_configurable_limits_without_credentials(self):
        with TemporaryDirectory() as directory:
            config = Path(directory) / "automation.yaml"
            runtime = Path(directory) / "automation.runtime.yaml"
            config.write_text(
                "spiderDuration: ${spiderTimeout}\n"
                "activeDuration: ${activeScanTimeout}\n"
                "alicePassword: ${ALICE_PASSWORD}\n",
                encoding="utf-8",
            )
            previous_config = run_zap.CONFIG
            previous_runtime = run_zap.RUNTIME_CONFIG
            run_zap.CONFIG = config
            run_zap.RUNTIME_CONFIG = runtime
            try:
                digest = run_zap.render_runtime_config(3, 12)
            finally:
                run_zap.CONFIG = previous_config
                run_zap.RUNTIME_CONFIG = previous_runtime

            rendered = runtime.read_text(encoding="utf-8")
            self.assertEqual(
                rendered,
                "spiderDuration: 3\n"
                "activeDuration: 12\n"
                "alicePassword: ${ALICE_PASSWORD}\n",
            )
            self.assertEqual(len(digest), 64)


if __name__ == "__main__":
    unittest.main()
