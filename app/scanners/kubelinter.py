import json
from pathlib import Path

from app.models import Finding
from app.scanners.base import Scanner


class KubeLinterScanner(Scanner):
    name = "kubelinter"

    def build_command(self, target: Path) -> list[str]:
        return [
            "kube-linter", "lint", str(target), "--format", "json",
            # Probe checks are off by default in KubeLinter; enable them so they can vote.
            "--include", "no-liveness-probe,no-readiness-probe,use-namespace",
        ]

    def parse(self, stdout: str) -> list[Finding]:
        data = json.loads(stdout) if stdout.strip() else {}
        findings: list[Finding] = []
        for report in data.get("Reports") or []:
            obj = report.get("Object", {})
            meta = obj.get("K8sObject", {})
            kind = meta.get("GroupVersionKind", {}).get("Kind", "?")
            # Fall back to "default" so the key matches Checkov's output for manifests without a namespace.
            namespace = meta.get("Namespace") or "default"
            name = meta.get("Name", "?")
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=report.get("Check", "unknown"),
                    resource=f"{kind}/{namespace}/{name}",
                    # KubeLinter has no severity levels; every finding is treated as a warning.
                    severity="MEDIUM",
                    message=report.get("Diagnostic", {}).get("Message", ""),
                )
            )
        return findings
