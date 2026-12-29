import json
from pathlib import Path

from app.models import Finding
from app.scanners.base import Scanner


def _canonical(raw: str) -> str:
    """Checkov reports 'Kind.namespace.name'; convert to 'Kind/namespace/name'."""
    parts = raw.split(".", 2)
    return "/".join(parts) if len(parts) == 3 else raw


class CheckovScanner(Scanner):
    name = "checkov"

    def build_command(self, target: Path) -> list[str]:
        return ["checkov", "-f", str(target), "--framework", "kubernetes", "-o", "json", "--quiet"]

    def parse(self, stdout: str) -> list[Finding]:
        data = json.loads(stdout)
        # Checkov returns a dict for one framework, a list when several ran.
        blocks = data if isinstance(data, list) else [data]
        findings: list[Finding] = []
        for block in blocks:
            for check in block.get("results", {}).get("failed_checks", []):
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=check.get("check_id", "unknown"),
                        resource=_canonical(check.get("resource", "unknown")),
                        severity=str(check.get("severity") or "UNKNOWN").upper(),
                        message=check.get("check_name", ""),
                    )
                )
        return findings
