from pydantic import BaseModel


class Finding(BaseModel):
    tool: str
    rule_id: str
    # Canonical form: Kind/namespace/name, e.g. Deployment/default/web
    resource: str
    severity: str
    message: str
    # Shared hardening concept, set by the consensus step when the rule is mapped.
    concept: str | None = None


class ScanResult(BaseModel):
    tool: str
    ok: bool
    error: str | None = None
    findings: list[Finding] = []
