"""Real-image companion collector (design doc §5.8).

Full ground truth on wild images is ill-posed, so we invert the claim: build a
**verified-present subset** per image and report recall only on that subset,
with no soundness claims. The verified set is the *rehabilitated sound oracle*:
soundness holds for the manifestation-verified subset, never completeness.

A component is verified-present iff a file in the image hashes-identically to a
file in a trusted upstream artifact (distro package pool, PyPI wheel, npm
tarball). This needs network + a local registry/puller; in the offline sandbox
we operate on already-exported image tars and a local upstream-hash index.

Two inputs:
  * image tars (from `skopeo copy docker://... oci-archive:...` or `docker save`)
  * an upstream hash index: {sha256: {purl, name, version, layer_class}}
    built offline from trusted artifacts (build_upstream_index()).
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from typing import Any

from . import attribution


def build_upstream_index(artifacts_dir: pathlib.Path, out_index: pathlib.Path) -> dict:
    """Hash every file in every trusted upstream artifact tree.

    Layout: artifacts_dir/<purl-safe>/<version>/<extracted files...>
    plus a sidecar meta.json per (purl,version) giving purl/name/layer_class.
    Produces a {sha256 -> component-claim} index used to verify presence.
    """
    artifacts_dir = pathlib.Path(artifacts_dir)
    index: dict[str, dict] = {}
    for meta_path in artifacts_dir.rglob("meta.json"):
        meta = json.loads(meta_path.read_text())
        root = meta_path.parent
        for p in root.rglob("*"):
            if p.is_file() and p.name != "meta.json":
                h = hashlib.sha256(p.read_bytes()).hexdigest()
                index[h] = {
                    "purl": meta["purl"],
                    "name": meta["name"],
                    "version": meta["version"],
                    "layer_class": meta.get("layer_class", "L0"),
                }
    out_index.parent.mkdir(parents=True, exist_ok=True)
    out_index.write_text(json.dumps(index, indent=2))
    return index


def verified_present_subset(image_tar: pathlib.Path, upstream_index: dict) -> dict[str, Any]:
    """Return components verified present in the image by upstream hash match.

    We reuse attribution's layer reader to get every file hash in the image,
    then intersect with the trusted upstream index. Components confirmed this
    way form the partial ground truth; everything else is 'unknown', NOT absent.
    """
    diffs = attribution.compute_layer_diffs(pathlib.Path(image_tar))
    # Effective filesystem: later layers override earlier; honor removals.
    fs: dict[str, str] = {}
    for ld in diffs:
        for rm in ld.removed:
            fs.pop(rm, None)
        fs.update(ld.added)

    verified: dict[str, dict] = {}
    for path, h in fs.items():
        claim = upstream_index.get(h)
        if claim:
            key = claim["purl"]
            entry = verified.setdefault(
                key,
                {
                    "purl": claim["purl"],
                    "name": claim["name"],
                    "version": claim["version"],
                    "layer_class": claim["layer_class"],
                    "evidence_class": "manifest_verified",
                    "arm": "real",
                    "confounders": [],
                    "files": [],
                },
            )
            entry["files"].append({"path": path, "sha256": h})

    return {
        "schema_version": "0.1",
        "image_name": pathlib.Path(image_tar).stem,
        "tier": "REAL",
        "corpus": "companion-real",
        "components": list(verified.values()),
        "closed_world": {
            "asserted": False,
            "note": "verified-present subset only; recall-only scoring, "
            "no soundness/FP claims (design doc §5.8)",
        },
        "coverage": {
            "files_total": len(fs),
            "files_matched": sum(len(c["files"]) for c in verified.values()),
            "components_verified": len(verified),
        },
    }


# Pull helper (network + tooling): documented, used outside the sandbox.
PULL_RECIPE = """\
# Acquire real images for the companion corpus (needs network + skopeo/crane):
#   skopeo copy docker://library/python:3.12-slim oci-archive:python-3.12-slim.tar
#   # or: docker pull ... && docker save ... -o image.tar
# Then:
#   python -m contruth.cli verify python-3.12-slim.tar --index upstream_index.json
"""
