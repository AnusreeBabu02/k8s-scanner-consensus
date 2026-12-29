from pathlib import Path

import yaml

RULES_FILE = Path(__file__).resolve().parent.parent / "rules" / "concepts.yaml"


def load_concepts(path: Path = RULES_FILE) -> dict[str, dict[str, list[str]]]:
    """Return {concept: {tool: [rule_id, ...]}} from the concepts file."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    concepts = data.get("concepts") or {}
    return {
        name: {tool: list(ids or []) for tool, ids in (spec.get("rules") or {}).items()}
        for name, spec in concepts.items()
    }
