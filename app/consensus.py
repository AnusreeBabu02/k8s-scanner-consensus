from collections import defaultdict

from app.models import Finding

AGREE_STATUSES = {"agree-fail", "agree-pass"}
PASS_STATUSES = {"agree-pass", "single-tool-pass"}
FAIL_STATUSES = {"agree-fail", "single-tool-fail"}


def _status(fired: set[str], covered: set[str]) -> str:
    if len(covered) == 1:
        return "single-tool-fail" if fired else "single-tool-pass"
    if fired == covered:
        return "agree-fail"
    if not fired:
        return "agree-pass"
    return "disagree"


def assess(
    findings: list[Finding],
    concepts: dict[str, dict[str, list[str]]],
    ok_tools: set[str],
    evaluated: set[str],
) -> dict:
    """Tag findings with their concept and score each evaluated resource.

    Two numbers come out per resource:
      - consensus_score: share of multi-tool concepts where the tools agree,
        whether they agree on a pass or a fail. Measures agreement only.
      - pass_rate: share of all evaluated concepts that pass. Measures hardening.

    `evaluated` holds the workload keys from the manifest. A "pass" only counts
    for a resource a tool was given, so resources outside this set are never
    scored. Findings on them are still returned, just unscored.
    Only tools that ran successfully can vote.
    """
    lookup: dict[tuple[str, str], str] = {}
    coverage: dict[str, set[str]] = {}
    for concept, rules in concepts.items():
        coverage[concept] = {tool for tool, ids in rules.items() if ids and tool in ok_tools}
        for tool, ids in rules.items():
            for rule_id in ids:
                lookup[(tool, rule_id)] = concept

    flagged: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for f in findings:
        concept = lookup.get((f.tool, f.rule_id))
        if concept:
            f.concept = concept
            flagged[f.resource][concept].add(f.tool)

    resources = {}
    for resource in sorted(evaluated):
        entries = {}
        for concept, tools in coverage.items():
            if not tools:
                continue
            fired = flagged[resource].get(concept, set()) & tools
            entries[concept] = {
                "status": _status(fired, tools),
                "flagged_by": sorted(fired),
                "covered_by": sorted(tools),
            }

        multi = [e["status"] for e in entries.values() if len(e["covered_by"]) >= 2]
        consensus_score = (
            round(sum(s in AGREE_STATUSES for s in multi) / len(multi), 2) if multi else None
        )

        statuses = [e["status"] for e in entries.values()]
        total = len(statuses)
        counts = {
            "pass": sum(s in PASS_STATUSES for s in statuses),
            "fail": sum(s in FAIL_STATUSES for s in statuses),
            "disagree": statuses.count("disagree"),
            "total": total,
        }
        pass_rate = round(counts["pass"] / total, 2) if total else None

        resources[resource] = {
            "consensus_score": consensus_score,
            "pass_rate": pass_rate,
            "counts": counts,
            "concepts": entries,
        }
    return resources
