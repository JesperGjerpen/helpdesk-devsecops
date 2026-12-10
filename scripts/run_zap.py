#!/usr/bin/env python3
"""Run the pinned authenticated ZAP plan and record execution evidence."""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "security" / "zap" / "automation.yaml"
OUTPUT = ROOT / "zap-artifacts"
REPORT = OUTPUT / "zap-results.json"
EXECUTION = OUTPUT / "zap-execution.json"
DIAGNOSTICS = OUTPUT / "zap-diagnostics.log"
RUNTIME_CONFIG = OUTPUT / "automation.runtime.yaml"
ZAP_VERSION = "2.16.1"
ZAP_UPSTREAM_IMAGE = (
    "zaproxy/zap-stable@sha256:"
    "7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab"
)
ZAP_IMAGE = "helpdesk-zap:2.16.1-gecko0.36.0"
ZAP_HOME = "/home/zap/.ZAP"
GECKODRIVER = "/opt/zap-drivers/geckodriver"
SENSITIVE_HEADERS = {
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
}
CONTAINER_PREFLIGHT_SCRIPT = r"""
uid="$(id -u)"
gid="$(id -g)"
java_user_home="$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^[[:space:]]*user.home = //p' | head -n 1)"
java_gecko_driver="$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^[[:space:]]*webdriver.gecko.driver = //p' | head -n 1)"
geckodriver_executable=false
if test -x /opt/zap-drivers/geckodriver && /opt/zap-drivers/geckodriver --version >/dev/null 2>&1; then
    geckodriver_executable=true
fi
zap_home_writable=false
output_directory_writable=false
automation_config_readable=false
test -w "$ZAP_HOME" && zap_home_writable=true
test -w /zap/wrk/output && output_directory_writable=true
test -r /zap/wrk/automation.yaml && automation_config_readable=true
printf 'ZAP_PREFLIGHT_UID=%s\n' "$uid"
printf 'ZAP_PREFLIGHT_GID=%s\n' "$gid"
printf 'ZAP_PREFLIGHT_HOME=%s\n' "$HOME"
printf 'ZAP_PREFLIGHT_JAVA_USER_HOME=%s\n' "$java_user_home"
printf 'ZAP_PREFLIGHT_ZAP_HOME_WRITABLE=%s\n' "$zap_home_writable"
printf 'ZAP_PREFLIGHT_OUTPUT_WRITABLE=%s\n' "$output_directory_writable"
printf 'ZAP_PREFLIGHT_CONFIG_READABLE=%s\n' "$automation_config_readable"
printf 'ZAP_PREFLIGHT_JAVA_GECKO_DRIVER=%s\n' "$java_gecko_driver"
printf 'ZAP_PREFLIGHT_GECKODRIVER_EXECUTABLE=%s\n' "$geckodriver_executable"
if [ "$uid" = 0 ] ||
   [ "$java_gecko_driver" != /opt/zap-drivers/geckodriver ] ||
   [ "$geckodriver_executable" != true ] ||
   [ "$HOME" != "$ZAP_HOME" ] ||
   [ "$java_user_home" != "$ZAP_HOME" ] ||
   [ "$zap_home_writable" != true ] ||
   [ "$output_directory_writable" != true ] ||
   [ "$automation_config_readable" != true ]; then
    exit 1
fi
exec zap.sh -dir "$ZAP_HOME" -cmd -version
"""


def redact_sensitive_text(text, password):
    if password:
        text = text.replace(password, "[REDACTED]")
    text = re.sub(
        r"(?i)\b(cookie|set-cookie|authorization|proxy-authorization)"
        r"\s*:\s*[^\r\n]*",
        r"\1: [REDACTED]",
        text,
    )
    return re.sub(
        r"(?i)\b(password|csrfmiddlewaretoken|csrftoken|sessionid)="
        r"[^&\s\"'<>]+",
        r"\1=[REDACTED]",
        text,
    )


def redact_report_value(value, password):
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_HEADERS:
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = redact_report_value(item, password)
        return redacted
    if isinstance(value, list):
        return [redact_report_value(item, password) for item in value]
    if isinstance(value, str):
        return redact_sensitive_text(value, password)
    return value


def redact_report_file(password):
    if not REPORT.is_file():
        return
    raw = REPORT.read_text(encoding="utf-8")
    try:
        report = json.loads(raw)
    except ValueError:
        REPORT.write_text(
            redact_sensitive_text(raw, password),
            encoding="utf-8",
        )
        return
    REPORT.write_text(
        json.dumps(redact_report_value(report, password), indent=2) + "\n",
        encoding="utf-8",
    )


def load_local_env(environment):
    env_file = ROOT / ".env"
    if not env_file.is_file():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        environment.setdefault(key.strip(), value.strip())


def redact_diagnostics(text, password):
    text = redact_sensitive_text(text, password)
    return "\n".join(text.splitlines()[-250:]) + "\n"


def write_execution(data):
    EXECUTION.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def render_runtime_config(spider_timeout, active_timeout):
    source = CONFIG.read_text(encoding="utf-8")
    values = {
        "${spiderTimeout}": str(spider_timeout),
        "${activeScanTimeout}": str(active_timeout),
    }
    for placeholder, value in values.items():
        if placeholder not in source:
            raise ValueError(f"ZAP configuration is missing {placeholder}")
        source = source.replace(placeholder, value)
    RUNTIME_CONFIG.write_text(source, encoding="utf-8")
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def write_github_output(name, value):
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with Path(output_path).open("a", encoding="utf-8") as output:
            output.write(f"{name}={value}\n")


def parse_container_preflight(output):
    values = {}
    for line in output.splitlines():
        if not line.startswith("ZAP_PREFLIGHT_") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key[len("ZAP_PREFLIGHT_"):]] = value

    def parse_integer(name):
        try:
            return int(values[name])
        except (KeyError, ValueError):
            return None

    def parse_boolean(name):
        value = values.get(name)
        if value == "true":
            return True
        if value == "false":
            return False
        return None

    return {
        "container_uid": parse_integer("UID"),
        "container_gid": parse_integer("GID"),
        "home_directory": values.get("HOME"),
        "java_user_home": values.get("JAVA_USER_HOME"),
        "zap_home_writable": parse_boolean("ZAP_HOME_WRITABLE"),
        "output_directory_writable": parse_boolean("OUTPUT_WRITABLE"),
        "automation_config_readable": parse_boolean("CONFIG_READABLE"),
        "java_gecko_driver": values.get("JAVA_GECKO_DRIVER"),
        "geckodriver_executable": parse_boolean("GECKODRIVER_EXECUTABLE"),
    }


def container_preflight_passed(exit_code, timed_out, details):
    return (
        exit_code == 0
        and not timed_out
        and details["container_uid"] is not None
        and details["container_uid"] != 0
        and details["container_gid"] is not None
        and details["home_directory"] == ZAP_HOME
        and details["java_user_home"] == ZAP_HOME
        and details["zap_home_writable"] is True
        and details["output_directory_writable"] is True
        and details["automation_config_readable"] is True
        and details["java_gecko_driver"] == GECKODRIVER
        and details["geckodriver_executable"] is True
    )


def inspect_zap_image_id(environment):
    result = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", ZAP_IMAGE],
        cwd=ROOT, env=environment, capture_output=True, text=True,
        timeout=30, check=False,
    )
    image_id = result.stdout.strip()
    if result.returncode != 0 or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ValueError("Derived ZAP image is unavailable; build the zap service first")
    return image_id


def run_compose_zap(arguments, environment, timeout_seconds, entrypoint=None):
    container_name = f"zap-dast-{uuid.uuid4().hex[:12]}"
    command = [
        "docker", "compose", "--profile", "dast", "run", "--rm", "--no-deps",
        "--pull", "never", "--name", container_name,
    ]
    if entrypoint:
        command.extend(["--entrypoint", entrypoint])
    command.extend(["zap", *arguments])
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        return result.returncode, f"{result.stdout}\n{result.stderr}", False
    except subprocess.TimeoutExpired as exc:
        output = "\n".join(
            part.decode(errors="replace") if isinstance(part, bytes) else part
            for part in (exc.stdout, exc.stderr)
            if part
        )
        try:
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            output += "\nFailed to remove timed-out ZAP container."
        return None, output, True
    except OSError as exc:
        return None, f"Unable to start Docker Compose ZAP scan: {exc}", False


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for path in (
        REPORT, EXECUTION, DIAGNOSTICS, RUNTIME_CONFIG,
        OUTPUT / "sites-before-active.yaml", OUTPUT / "sites-after-active.yaml",
    ):
        path.unlink(missing_ok=True)

    environment = os.environ.copy()
    load_local_env(environment)
    plan_timeout = int(environment.get("DAST_PLAN_TIMEOUT_SECONDS", "1800"))
    active_timeout = int(
        environment.get("DAST_ACTIVE_SCAN_TIMEOUT_MINUTES", "15")
    )
    spider_timeout = int(
        environment.get("DAST_SPIDER_TIMEOUT_MINUTES", "5")
    )
    execution = {
        "enabled": True,
        "status": "NOT_STARTED",
        "exit_code": None,
        "configuration_validation_status": "NOT_RUN",
        "configuration_validation_started": False,
        "configuration_check_exit_code": None,
        "configuration_validation_duration_seconds": None,
        "container_initialization_status": "NOT_RUN",
        "container_initialization_exit_code": None,
        "container_initialization_duration_seconds": None,
        "container_uid": None,
        "container_gid": None,
        "home_directory": None,
        "java_user_home": None,
        "zap_home_writable": None,
        "output_directory_writable": None,
        "automation_config_readable": None,
        "zap_version": ZAP_VERSION,
        # A local image ID is not a registry manifest digest.
        "zap_container_digest": None,
        "zap_upstream_digest": ZAP_UPSTREAM_IMAGE.split("@", 1)[1],
        "zap_image_ref": ZAP_IMAGE,
        "zap_image_id": None,
        "java_gecko_driver": None,
        "geckodriver_executable": None,
        "configuration_sha256": None,
        "effective_configuration_sha256": None,
        "configuration_id": None,
        "duration_seconds": None,
        "total_duration_seconds": None,
        "auth_validation_status": "NOT_CONFIRMED",
        "report_available": False,
        "time_limit_reached": False,
        "incomplete_scan": True,
        "time_limits": {
            "plan_seconds": plan_timeout,
            "spider_minutes": spider_timeout,
            "active_scan_minutes": active_timeout,
        },
        "error": None,
    }

    password = environment.get("ALICE_PASSWORD")
    if not password:
        execution["status"] = "FAILED"
        execution["error"] = (
            "ALICE_PASSWORD is missing; generate the synthetic .env first"
        )
        write_execution(execution)
        write_github_output("dast_status", "failure")
        print(execution["error"], file=sys.stderr)
        return 0
    if not CONFIG.is_file():
        execution["status"] = "FAILED"
        execution["error"] = "Version-controlled ZAP configuration is missing"
        write_execution(execution)
        write_github_output("dast_status", "failure")
        print(execution["error"], file=sys.stderr)
        return 0
    config_hash = hashlib.sha256(CONFIG.read_bytes()).hexdigest()
    execution["configuration_sha256"] = config_hash
    execution["configuration_id"] = f"sha256:{config_hash}"
    if min(plan_timeout, active_timeout, spider_timeout) <= 0:
        execution["status"] = "FAILED"
        execution["error"] = "DAST time limits must be positive integers"
        write_execution(execution)
        write_github_output("dast_status", "failure")
        print(execution["error"], file=sys.stderr)
        return 0
    try:
        execution["effective_configuration_sha256"] = render_runtime_config(
            spider_timeout, active_timeout
        )
    except (OSError, ValueError) as exc:
        execution["status"] = "FAILED"
        execution["error"] = f"Unable to render runtime ZAP configuration: {exc}"
        write_execution(execution)
        write_github_output("dast_status", "failure")
        print(execution["error"], file=sys.stderr)
        return 0

    if hasattr(os, "getuid"):
        environment["ZAP_RUN_UID"] = str(os.getuid())
        environment["ZAP_RUN_GID"] = str(os.getgid())
    else:
        environment.setdefault("ZAP_RUN_UID", "1000")
        environment.setdefault("ZAP_RUN_GID", "1000")

    try:
        execution["zap_image_id"] = inspect_zap_image_id(environment)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        execution["status"] = "INITIALIZATION_FAILED"
        execution["container_initialization_status"] = "FAILED"
        execution["error"] = redact_sensitive_text(str(exc), password)
        RUNTIME_CONFIG.unlink(missing_ok=True)
        write_execution(execution)
        write_github_output("dast_status", "failure")
        print(execution["error"], file=sys.stderr)
        return 0

    total_started = time.monotonic()
    initialization_started = time.monotonic()
    initialization_code, initialization_output, initialization_timeout = (
        run_compose_zap(
            ["-c", CONTAINER_PREFLIGHT_SCRIPT],
            environment,
            min(plan_timeout + 300, 180),
            entrypoint="/bin/sh",
        )
    )
    initialization_details = parse_container_preflight(initialization_output)
    execution.update(initialization_details)
    execution["container_initialization_exit_code"] = initialization_code
    execution["container_initialization_duration_seconds"] = round(
        time.monotonic() - initialization_started, 3
    )
    initialization_passed = container_preflight_passed(
        initialization_code,
        initialization_timeout,
        initialization_details,
    )
    execution["container_initialization_status"] = (
        "PASSED"
        if initialization_passed
        else ("TIMEOUT" if initialization_timeout else "FAILED")
    )

    output = initialization_output
    timed_out = False
    exit_code = initialization_code
    scan_duration = 0.0
    validation_timeout = False

    if initialization_passed:
        execution["configuration_validation_started"] = True
        validation_started = time.monotonic()
        validation_code, validation_output, validation_timeout = (
            run_compose_zap(
                [
                    "-dir", ZAP_HOME,
                    "-cmd", "-autocheck",
                    "/zap/wrk/output/automation.runtime.yaml",
                ],
                environment,
                min(plan_timeout + 300, 180),
            )
        )
        execution["configuration_check_exit_code"] = validation_code
        execution["configuration_validation_duration_seconds"] = round(
            time.monotonic() - validation_started, 3
        )
        execution["configuration_validation_status"] = (
            "PASSED"
            if validation_code == 0 and not validation_timeout
            else "FAILED"
        )
        output = f"{output}\n{validation_output}"
        timed_out = validation_timeout
        exit_code = validation_code

    if execution["configuration_validation_status"] == "PASSED":
        scan_started = time.monotonic()
        exit_code, scan_output, timed_out = run_compose_zap(
            [
                "-dir", ZAP_HOME,
                "-cmd", "-autorun",
                "/zap/wrk/output/automation.runtime.yaml",
            ],
            environment,
            plan_timeout + 300,
        )
        scan_duration = round(time.monotonic() - scan_started, 3)
        output = f"{output}\n{scan_output}"

    RUNTIME_CONFIG.unlink(missing_ok=True)
    redact_report_file(password)
    total_duration = round(time.monotonic() - total_started, 3)
    safe_output = redact_diagnostics(output, password)
    DIAGNOSTICS.write_text(safe_output, encoding="utf-8")
    report_available = REPORT.is_file() and REPORT.stat().st_size > 0
    scan_time_limit_reached = timed_out or bool(re.search(
        r"(?i)(?:maximum|max)\s+(?:active\s+)?scan duration"
        r".{0,40}(?:reached|exceeded|limit)|"
        r"(?:active scan|spider).{0,80}(?:timed out|time limit|duration limit)|"
        r"\bjob.{0,30}stopped\b|automation\.info\.jobstopped",
        output,
    ))
    success = (
        initialization_passed
        and execution["configuration_validation_status"] == "PASSED"
        and exit_code == 0
        and not timed_out
        and not scan_time_limit_reached
        and report_available
    )
    if success:
        status = "SUCCESS"
    elif not initialization_passed:
        status = (
            "INITIALIZATION_TIMEOUT"
            if initialization_timeout else "INITIALIZATION_FAILED"
        )
    elif timed_out:
        status = "TIMEOUT"
    elif scan_time_limit_reached:
        status = "INCOMPLETE"
    else:
        status = "FAILED"
    execution.update({
        "status": status,
        "exit_code": exit_code,
        "duration_seconds": scan_duration,
        "total_duration_seconds": total_duration,
        "auth_validation_status": "PASSED" if success else "NOT_CONFIRMED",
        "report_available": report_available,
        "time_limit_reached": scan_time_limit_reached,
        "incomplete_scan": not success,
    })
    if not initialization_passed:
        execution["error"] = (
            "ZAP container initialization preflight failed before "
            "Automation Framework validation"
        )
    elif validation_timeout:
        execution["error"] = (
            "The pinned ZAP Automation Framework configuration check exceeded "
            "its 180-second limit"
        )
    elif timed_out:
        execution["error"] = (
            "ZAP exceeded the plan time limit plus the 300-second startup/reporting grace period"
        )
    elif scan_time_limit_reached:
        execution["error"] = "ZAP diagnostics indicate a scan time limit was reached"
    elif execution["configuration_validation_status"] != "PASSED":
        execution["error"] = (
            "ZAP initialized successfully but Automation Framework "
            "configuration validation failed "
            f"(exit status {validation_code})"
        )
    elif exit_code != 0:
        execution["error"] = f"ZAP/Automation Framework exited with status {exit_code}"
    elif not report_available:
        execution["error"] = "ZAP completed without producing its required JSON report"

    write_execution(execution)
    write_github_output("dast_status", "success" if success else "failure")
    if safe_output.strip():
        print(safe_output, end="")
    print(
        f"ZAP status={execution['status']} "
        f"duration_seconds={scan_duration} report_available={report_available}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
