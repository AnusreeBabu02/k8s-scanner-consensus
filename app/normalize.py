from collections import defaultdict

from app.models import Finding


def group_by_resource(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Group findings by canonical resource key (Kind/namespace/name)."""
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        grouped[f.resource].append(f)
    return dict(grouped)
