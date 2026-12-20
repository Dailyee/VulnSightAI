"""Headless Bob generation adapter based on the supplied summary workflow."""

import json
import os
import subprocess  # nosec B404 - intentional CLI adapter, not a shell
import tempfile
from pathlib import Path
from shutil import which

from .config import Settings


class BobError(RuntimeError):
    """Safe, user-readable generation failure."""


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


class BobProvider:
    def __init__(self, settings: Settings):
        self.settings = settings

    def generate(self, prompt: str) -> str:
        """Use a fresh workspace, no shell, no inherited app secrets or MCP."""
        if not self.settings.bob_enabled or not self.settings.bob_key:
            raise BobError("Set BOB_ENABLED=true and BOB_API_KEY on an approved isolated host.")
        binary = which("bob")
        if not binary:
            raise BobError("Bob CLI is not installed or not on PATH.")
        with tempfile.TemporaryDirectory(prefix="vulnsight-bob-") as workspace:
            home = Path(workspace) / "home"
            home.mkdir(mode=0o700)
            cmd = [
                binary,
                "run",
                "--format",
                "json",
                "--log-level",
                "silent",
                "--disable-mcp",
            ]
            if self.settings.bob_team:
                cmd += ["--team-id", self.settings.bob_team]
            if self.settings.bob_accept_license:
                cmd.append("--accept-license")
            cmd += ["--workspace", workspace, prompt]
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
                raise BobError(f"Bob exited with code {proc.returncode}.")
            return parse_response(proc.stdout)
