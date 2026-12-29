"""Produce a hardened copy of a manifest.

Applies these fixes to every container in a workload:
  - runAsNonRoot: true, with runAsUser set to DEFAULT_UID when missing or 0
  - allowPrivilegeEscalation: false
  - privileged: false
  - readOnlyRootFilesystem: true, with an emptyDir mounted at /tmp when no
    writable scratch path exists
  - capabilities.drop includes ALL

DEFAULT_UID and the /tmp emptyDir are guesses. The image may need a different
UID or write path, so review the output before deploying it.
"""
from io import StringIO

from ruamel.yaml import YAML

from app.breakage import SCRATCH_PATHS, _is_under, _pod_spec
from app.manifest import WORKLOAD_KINDS

DEFAULT_UID = 10001
SCRATCH_VOLUME = "tmp-scratch"
HEADER = (
    "# Hardened by k8s-consensus. Review runAsUser and the /tmp emptyDir\n"
    "# before deploying, since the image may need a different UID or write path.\n"
)


def _effective(container_sc: dict, pod_sc: dict, key: str):
    value = container_sc.get(key)
    return value if value is not None else pod_sc.get(key)


def _harden_container(pod: dict, pod_sc: dict, container: dict, where: str, changes: list[str]) -> None:
    sc = container.get("securityContext") or {}
    container["securityContext"] = sc

    def set_if_different(key, value, label):
        if sc.get(key) != value:
            sc[key] = value
            changes.append(f"{where}: {label}")

    if _effective(sc, pod_sc, "runAsNonRoot") is not True:
        set_if_different("runAsNonRoot", True, "runAsNonRoot=true")

    uid = _effective(sc, pod_sc, "runAsUser")
    if uid is None or uid == 0:
        set_if_different("runAsUser", DEFAULT_UID, f"runAsUser={DEFAULT_UID}")

    set_if_different("privileged", False, "privileged=false")
    set_if_different("allowPrivilegeEscalation", False, "allowPrivilegeEscalation=false")

    mounts = container.get("volumeMounts") or []
    writable = [m.get("mountPath", "") for m in mounts if not m.get("readOnly")]
    has_scratch = any(_is_under(p, base) for p in writable for base in SCRATCH_PATHS)
    if not has_scratch:
        if any(m.get("mountPath") == "/tmp" for m in mounts):
            changes.append(f"{where}: read-only /tmp mount left as-is, review it")
        else:
            volumes = pod.setdefault("volumes", [])
            if not any(v.get("name") == SCRATCH_VOLUME for v in volumes):
                volumes.append({"name": SCRATCH_VOLUME, "emptyDir": {}})
            container.setdefault("volumeMounts", []).append(
                {"name": SCRATCH_VOLUME, "mountPath": "/tmp"}
            )
            changes.append(f"{where}: added emptyDir mounted at /tmp")

    set_if_different("readOnlyRootFilesystem", True, "readOnlyRootFilesystem=true")

    caps = sc.get("capabilities") or {}
    drops = list(caps.get("drop") or [])
    if "ALL" not in drops:
        caps["drop"] = drops + ["ALL"]
        sc["capabilities"] = caps
        changes.append(f"{where}: capabilities.drop += ALL")


def harden(content: bytes) -> dict:
    """Return {'yaml': hardened manifest text, 'changes': [description, ...]}.

    Raises ruamel.yaml.YAMLError if the input is not valid YAML.
    """
    yaml = YAML()  # round-trip mode keeps comments and key order
    docs = list(yaml.load_all(content.decode("utf-8")))

    changes: list[str] = []
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") not in WORKLOAD_KINDS:
            continue
        pod = _pod_spec(doc)
        if not pod:
            continue
        resource = f"{doc['kind']}/{(doc.get('metadata') or {}).get('name', '?')}"
        pod_sc = pod.get("securityContext") or {}
        for container in pod.get("containers") or []:
            where = f"{resource} container {container.get('name', '?')}"
            _harden_container(pod, pod_sc, container, where, changes)

    stream = StringIO()
    yaml.dump_all(docs, stream)
    return {"yaml": HEADER + stream.getvalue(), "changes": changes}
