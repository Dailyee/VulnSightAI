"""Headless Bob generation adapter based on the supplied summary workflow."""

import json
import os
import re
import stat
import subprocess  # nosec B404 - intentional CLI adapter, not a shell
import tempfile
from pathlib import Path
from shutil import which

from .config import Settings


class BobError(RuntimeError):
    """Safe, user-readable generation failure."""


def dedicated_home(configured: str) -> Path:
    """Require an existing private dedicated directory, never the normal HOME or project."""
    try:
        path = Path(configured).expanduser()
        if not path.is_absolute() or path.is_symlink():
            raise ValueError
        path = path.resolve(strict=True)
        info = path.stat()
        personal = Path.home().resolve()
        project = Path(__file__).resolve().parents[2]
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_mode & 0o077
            or not hasattr(os, "getuid")
            or info.st_uid != os.getuid()
            or path == personal
            or path in personal.parents
            or path == project
            or path in project.parents
            or project in path.parents
        ):
            raise ValueError
        return path
    except (OSError, ValueError, RuntimeError) as exc:
        raise BobError(
            "BOB_HOME_DIR must be an existing private, owned dedicated directory outside the project (mode 700)."
        ) from exc


def parse_response(stdout: str) -> str:
    """Accept only a successful terminal JSON result envelope."""
    for line in reversed(stdout.strip().splitlines()):
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict) or obj.get("type") != "result":
            continue
        if obj.get("status") not in ("success", "completed", "ok"):
            raise BobError("Bob reported a failed result.")
        message = obj.get("last_message") or obj.get("result") or obj.get("message")
        if isinstance(message, str) and message.strip() and len(message) <= 24000:
            return message.strip()
        raise BobError("Bob returned an empty or oversized result.")
    raise BobError("Bob did not return a valid result envelope.")


def parse_classic_response(stdout: str) -> str:
    """Parse the observed classic CLI completion markers and JSON statistics.

    A plain JSON response field is also accepted when no markers are present.
    Do not mistake telemetry, diagnostics, or partial completions for an answer.
    """
    parts = re.split(r"(?m)^---output---[ \t]*\r?$", stdout.strip())
    if len(parts) not in (1, 3):
        raise BobError("Bob returned ambiguous completion output.")
    try:
        envelope = json.loads(parts[-1].strip())
    except ValueError as exc:
        raise BobError("Bob did not return valid JSON statistics.") from exc
    if not isinstance(envelope, dict) or not isinstance(envelope.get("response"), str):
        raise BobError("Bob returned an unexpected classic response.")
    stats = envelope.get("stats")
    if not isinstance(stats, dict):
        raise BobError("Bob returned no execution statistics.")
    tools = stats.get("tools")
    if not isinstance(tools, dict) or not isinstance(tools.get("byName"), dict):
        raise BobError("Bob returned no tool statistics.")
    if set(tools["byName"]) - {"attempt_completion"}:
        raise BobError("Bob reported unexpected tool activity; answer discarded.")
    if tools.get("totalFail", 0):
        raise BobError("Bob reported failed tool activity.")
    message = parts[1].strip() if len(parts) == 3 else envelope["response"].strip()
    if len(parts) == 3 and envelope["response"].strip() not in ("", message):
        raise BobError("Bob returned conflicting completion outputs.")
    if not message or len(message) > 24000:
        raise BobError("Bob returned an empty or oversized result.")
    return message


class BobProvider:
    def __init__(self, settings: Settings):
        self.settings = settings

    def generate(self, prompt: str) -> str:
        """Use a fresh workspace, no shell and no inherited app secrets."""
        if not self.settings.bob_enabled or not self.settings.bob_key:
            raise BobError("Set BOB_ENABLED=true and BOB_API_KEY on an approved isolated host.")
        binary = which("bob")
        if not binary:
            raise BobError("Bob CLI is not installed or not on PATH.")
        with tempfile.TemporaryDirectory(prefix="vulnsight-bob-") as workspace:
            if self.settings.bob_home_dir:
                home = dedicated_home(self.settings.bob_home_dir)
            else:
                home = Path(workspace) / "home"
                home.mkdir(mode=0o700)
            if self.settings.bob_cli_mode == "classic":
                cmd = [
                    binary,
                    "--chat-mode",
                    "ask",
                    "--sandbox",
                    "--approval-mode",
                    "default",
                    "--output-format",
                    "json",
                ]
            elif self.settings.bob_cli_mode == "run":
                cmd = [
                    binary,
                    "run",
                    "--format",
                    "json",
                    "--log-level",
                    "silent",
                    "--disable-mcp",
                ]
            else:
                raise BobError("Unsupported Bob CLI mode.")
            if self.settings.bob_team:
                cmd += ["--team-id", self.settings.bob_team]
            if self.settings.bob_accept_license:
                cmd.append("--accept-license")
            if self.settings.bob_cli_mode == "run":
                cmd += ["--workspace", workspace]
            cmd.append(prompt)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "BOB_API_KEY": self.settings.bob_key,
            }
            for key in (
                "HTTPS_PROXY",
                "HTTP_PROXY",
                "NO_PROXY",
                "https_proxy",
                "http_proxy",
                "no_proxy",
                "SSL_CERT_FILE",
                "NODE_EXTRA_CA_CERTS",
            ):
                if key in os.environ:
                    env[key] = os.environ[key]
            try:
                # No shell, fixed command and explicit operator opt-in. OS sandbox is external.
                proc = subprocess.run(  # nosec B603
                    cmd,
                    cwd=workspace,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=self.settings.bob_timeout,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise BobError("Bob could not finish the request.") from exc
            if proc.returncode:
                if "Unknown arguments:" in proc.stderr:
                    raise BobError("Bob rejected CLI flags. Check bob --help and BOB_CLI_MODE.")
                raise BobError(f"Bob exited with code {proc.returncode}. Check Bob configuration.")
            if self.settings.bob_cli_mode == "classic":
                return parse_classic_response(proc.stdout)
            return parse_response(proc.stdout)
