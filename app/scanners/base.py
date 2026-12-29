import subprocess
from abc import ABC, abstractmethod
from pathlib import Path

from app.models import Finding, ScanResult

SCAN_TIMEOUT = 120


class Scanner(ABC):
    name: str

    @abstractmethod
    def build_command(self, target: Path) -> list[str]:
        """Return the command line for scanning the target file or directory."""

    @abstractmethod
    def parse(self, stdout: str) -> list[Finding]:
        """Turn the tool's raw output into normalized findings."""

    def run(self, target: Path) -> ScanResult:
        cmd = self.build_command(target)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=SCAN_TIMEOUT,
            )
        except FileNotFoundError:
            return ScanResult(tool=self.name, ok=False, error=f"{cmd[0]} not installed")
        except subprocess.TimeoutExpired:
            return ScanResult(tool=self.name, ok=False, error="scan timed out")

        # Most scanners exit non-zero when they find issues, so judge by parsing.
        try:
            findings = self.parse(proc.stdout)
        except Exception as exc:  # noqa: BLE001
            return ScanResult(
                tool=self.name,
                ok=False,
                error=f"could not parse output: {exc}; stderr: {proc.stderr[:300]}",
            )
        return ScanResult(tool=self.name, ok=True, findings=findings)
