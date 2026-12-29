"""Heuristic breakage warnings for two hardening fixes.

These are guesses from the manifest alone. They cannot see what the image
writes or which user it runs as. Treat each result as a prompt to check the
workload, not as a prediction.
"""
import yaml

from app.manifest import WORKLOAD_KINDS

# Common paths an app writes to at runtime. A writable mount here makes a
# read-only root filesystem less likely to break the app.
SCRATCH_PATHS = ("/tmp", "/var/tmp", "/var/run", "/var/cache", "/var/log", "/home")

DISCLAIMER = (
    "Heuristic warnings from the manifest only. "
    "Verify on a running workload before relying on them."
)


def _warn(level: str, concept: str, heuristic: str, reason: str) -> dict:
    return {"level": level, "concept": concept, "heuristic": heuristic, "reason": reason}


def _pod_spec(doc: dict) -> dict | None:
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job = (spec.get("jobTemplate") or {}).get("spec") or {}
        return (job.get("template") or {}).get("spec")
    return (spec.get("template") or {}).get("spec")


def _is_under(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip("/") + "/")


def _rofs_warnings(container: dict) -> list[dict]:
    if (container.get("securityContext") or {}).get("readOnlyRootFilesystem") is True:
        return []
    writable = [
        m.get("mountPath", "")
        for m in container.get("volumeMounts") or []
        if not m.get("readOnly")
    ]
    scratch = [p for p in writable if any(_is_under(p, base) for base in SCRATCH_PATHS)]
    if scratch:
        return [_warn(
            "info", "read-only-rootfs", "rofs-has-scratch",
            "Writable mounts exist under common scratch paths "
            f"({', '.join(scratch)}). Check that the app writes only there.",
        )]
    return [_warn(
        "warn", "read-only-rootfs", "rofs-no-scratch-mount",
        "No writable volume is mounted at /tmp, /var/cache, /var/log or similar. "
        "An app that writes to any of these paths will fail once the root filesystem is read-only.",
    )]


def _nonroot_warnings(pod_sc: dict, container_sc: dict) -> list[dict]:
    def pick(key):
        value = container_sc.get(key)
        return value if value is not None else pod_sc.get(key)

    if pick("runAsNonRoot") is True:
        return []
    uid = pick("runAsUser")
    if uid == 0:
        return [_warn(
            "warn", "run-as-non-root", "nonroot-uid-zero",
            "runAsUser is 0 (root). That conflicts with runAsNonRoot, so set a non-zero UID.",
        )]
    if uid is None:
        return [_warn(
            "warn", "run-as-non-root", "nonroot-no-runasuser",
            "runAsNonRoot is not set, and runAsUser is not set either. Setting runAsNonRoot "
            "alone makes the kubelet refuse to start the container if the image runs as root "
            "(USER 0 or no USER). Set runAsUser to a non-zero UID the app supports, or confirm "
            "the image's USER.",
        )]
    return [_warn(
        "info", "run-as-non-root", "nonroot-uid-set",
        f"runAsUser is {uid}. Check that this UID can write to the paths the app uses, "
        "since root-owned files may block it.",
    )]


def analyze(content: bytes) -> dict[str, list[dict]]:
    """Return {resource_key: [warning, ...]} for each workload in the manifest."""
    try:
        docs = list(yaml.safe_load_all(content))
    except yaml.YAMLError:
        return {}

    results: dict[str, list[dict]] = {}
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") not in WORKLOAD_KINDS:
            continue
        pod_spec = _pod_spec(doc)
        if not pod_spec:
            continue
        meta = doc.get("metadata") or {}
        key = f"{doc['kind']}/{meta.get('namespace') or 'default'}/{meta.get('name') or '?'}"
        pod_sc = pod_spec.get("securityContext") or {}

        warnings: list[dict] = []
        for container in pod_spec.get("containers") or []:
            name = container.get("name", "?")
            container_sc = container.get("securityContext") or {}
            for w in _rofs_warnings(container) + _nonroot_warnings(pod_sc, container_sc):
                warnings.append({"container": name, **w})
        results[key] = warnings
    return results
