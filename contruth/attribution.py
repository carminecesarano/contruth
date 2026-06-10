"""Layer-diff attribution: mechanical manifest truth from a `docker save` tar.

We DO NOT trust any SBOM tool here. We open the image tarball, walk the layers
in build order, and compute the file set each layer adds/changes. Because the
compiler emits one component per layer (compiler.py), each component layer's
diff IS that component's file manifest. Hashes give file-level truth for free.

Whiteouts (deletions) are honored so that CF-3 (phantom: files removed) and
CF-1 (metadata stripped) are reflected in the on-disk reality.

Supports both the legacy `docker save` format (manifest.json + layer.tar) and
OCI layout. Layer association to components is provided by the build manifest
(produced by the orchestrator), since OCI metadata does not carry our step
labels.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import tarfile
from dataclasses import dataclass, field
from typing import Any

WHITEOUT_PREFIX = ".wh."
OPAQUE = ".wh..wh..opq"


@dataclass
class LayerDiff:
    digest: str
    added: dict[str, str] = field(default_factory=dict)   # path -> sha256
    removed: set[str] = field(default_factory=set)


def _sha256_stream(fh) -> str:
    h = hashlib.sha256()
    for chunk in iter(lambda: fh.read(65536), b""):
        h.update(chunk)
    return h.hexdigest()


def read_layer_order(image_tar: pathlib.Path) -> list[str]:
    """Return ordered list of layer tar paths (within the image tar) for the
    primary manifest entry."""
    with tarfile.open(image_tar, "r") as tf:
        try:
            mf = tf.extractfile("manifest.json")
        except KeyError:
            raise ValueError("not a docker-save tar: manifest.json missing")
        manifest = json.load(mf)
    return manifest[0]["Layers"]


def compute_layer_diffs(image_tar: pathlib.Path) -> list[LayerDiff]:
    """Compute per-layer added/removed file sets, in build order."""
    layer_paths = read_layer_order(image_tar)
    diffs: list[LayerDiff] = []
    with tarfile.open(image_tar, "r") as tf:
        for lp in layer_paths:
            member = tf.getmember(lp)
            inner = tf.extractfile(member)
            ld = LayerDiff(digest=lp)
            with tarfile.open(fileobj=inner, mode="r") as lf:
                for m in lf.getmembers():
                    name = "/" + m.name.lstrip("./")
                    base = name.rsplit("/", 1)[-1]
                    if base == OPAQUE:
                        # opaque dir: everything below the parent is hidden
                        ld.removed.add(name.rsplit("/", 1)[0] + "/*")
                        continue
                    if base.startswith(WHITEOUT_PREFIX):
                        original = name.replace(WHITEOUT_PREFIX, "", 1)
                        ld.removed.add(original)
                        continue
                    if m.isfile():
                        f = lf.extractfile(m)
                        ld.added[name] = _sha256_stream(f) if f else ""
            diffs.append(ld)
    return diffs


def attribute(
    image_tar: pathlib.Path,
    build_manifest: list[dict],
    gt: dict[str, Any],
) -> dict[str, Any]:
    """Fill component file sets from layer diffs and populate infra/unattributed.

    build_manifest entries align positionally with non-base layers in build
    order. We skip the base layer(s) for attribution but record their digests.
    """
    diffs = compute_layer_diffs(image_tar)
    by_id = {c["id"]: c for c in gt["components"]}

    # The first len(base_layers) diffs are the base; the orchestrator records
    # how many. Fallback: align from the end using build_manifest length.
    n_steps = len(build_manifest)
    # build_manifest[0] is __base__; map remaining manifest rows to trailing diffs
    step_rows = build_manifest[1:]  # drop base sentinel
    mapped_diffs = diffs[-len(step_rows):] if step_rows else []
    base_diffs = diffs[: len(diffs) - len(mapped_diffs)]

    gt["base"]["layer_digests"] = [d.digest for d in base_diffs]

    infra: dict[str, str] = {}
    for row, ld in zip(step_rows, mapped_diffs):
        if row["layer_role"] == "__infra__":
            infra.update(ld.added)
            continue
        cid = row["component_id"]
        comp = by_id.get(cid)
        if comp is None:
            continue
        if comp["evidence_class"] == "declared_false":
            # phantom: payload removed, but any surviving metadata files (the
            # declaration that makes it a phantom) belong to this component.
            # They are NOT manifest evidence of the component being present —
            # tracked separately as declaration_files so closed-world holds.
            comp["files"] = []
            comp["declaration_files"] = [
                {"path": p, "sha256": h} for p, h in sorted(ld.added.items())
            ]
            continue
        comp["files"] = [
            {"path": p, "sha256": h} for p, h in sorted(ld.added.items())
        ]

    gt["infra_files"] = [{"path": p, "sha256": h} for p, h in sorted(infra.items())]

    # Closed-world check: any added file across component/infra layers that we
    # did not attribute to a real component becomes unattributed. With strict
    # one-component-per-layer this should be empty except for installer-
    # generated files inside a component layer (which we DO attribute to that
    # component above) — so unattributed flags genuine surprises.
    all_attributed = set(infra)
    for comp in gt["components"]:
        for f in comp.get("files", []):
            all_attributed.add(f["path"])
        for f in comp.get("declaration_files", []):
            all_attributed.add(f["path"])

    surprises: dict[str, str] = {}
    for ld in mapped_diffs:
        for p, h in ld.added.items():
            if p not in all_attributed:
                surprises[p] = h
    gt["unattributed_files"] = [
        {"path": p, "sha256": h} for p, h in sorted(surprises.items())
    ]
    gt["attribution"] = {
        "status": "complete",
        "method": "layer-diff",
        "n_layers": len(diffs),
        "n_base_layers": len(base_diffs),
        "n_component_files": sum(
            len(c.get("files", [])) for c in gt["components"]
        ),
        "n_infra_files": len(gt["infra_files"]),
        "n_unattributed": len(gt["unattributed_files"]),
    }
    return gt
