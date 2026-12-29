from yaml import YAMLError, safe_load_all

# Kinds the consensus step scores. Pods that a workload creates from its
# template are not in the manifest, so they are never scored separately.
WORKLOAD_KINDS = {
    "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod",
}


def workload_resources(content: bytes) -> set[str]:
    """Return canonical keys (Kind/namespace/name) for workloads in the manifest."""
    try:
        docs = list(safe_load_all(content))
    except YAMLError:
        return set()
    keys: set[str] = set()
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") not in WORKLOAD_KINDS:
            continue
        meta = doc.get("metadata") or {}
        namespace = meta.get("namespace") or "default"
        name = meta.get("name") or "?"
        keys.add(f"{doc['kind']}/{namespace}/{name}")
    return keys
