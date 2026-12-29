# K8s Scanner Consensus

Phase 2: scanner outputs are normalized to a shared resource key (`Kind/namespace/name`), mapped to hardening concepts in `rules/concepts.yaml`, and compared per resource.

## Consensus

For each concept, a tool votes only if it has at least one rule mapped to that concept and ran successfully. Statuses:

- `agree-fail`: every covering tool flagged the resource
- `agree-pass`: no covering tool flagged it
- `disagree`: some covering tools flagged it and others did not
- `single-tool-fail` / `single-tool-pass`: only one tool can check this concept

`consensus_score` is the share of multi-tool concepts where the tools agree (0 to 1), or `null` if no concept has two tools.

## Run

    docker build -t k8s-consensus .
    docker run --rm -p 8000:8000 k8s-consensus
    curl -F "manifest=@samples/vulnerable.yaml" http://localhost:8000/scan

Tests (outside Docker, needs `pip install -r requirements.txt`):

    PYTHONPATH=. python3 tests/test_consensus.py
