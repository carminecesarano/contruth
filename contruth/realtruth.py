"""Post-build ground-truth ingest for the real `docker build` path.

After `docker build` + `docker save`, the image contains build-time capture
records under /contruth/gt/. This module turns them into the ground-truth
document — which now reflects REAL transitive resolution (apt deps, pip's full
resolution, npm's nested tree), not the authored recipe — then attaches
file-level hashes via layer-diff attribution and applies the confounder LABEL
changes (the filesystem half was already baked into the build by dockergen).

This is the genuinely-faithful arm: constructive truth captured from the
trusted build, with real bundling/transitive structure included.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import tarfile
from typing import Any

from . import attribution


def _read_image_files(image_tar: pathlib.Path, prefix: str) -> dict[str, bytes]:
    """Read files under `prefix` from the effective filesystem of the image."""
    layer_paths = attribution.read_layer_order(pathlib.Path(image_tar))
    fs: dict[str, bytes] = {}
    with tarfile.open(image_tar, "r") as tf:
        for lp in layer_paths:
            inner = tf.extractfile(tf.getmember(lp))
            with tarfile.open(fileobj=inner, mode="r") as lf:
                for m in lf.getmembers():
                    name = "/" + m.name.lstrip("./")
                    if name.startswith(prefix) and m.isfile():
                        f = lf.extractfile(m)
                        if f:
                            fs[name] = f.read()
    return fs


def ingest(image_tar: pathlib.Path, recipe: dict[str, Any]) -> dict[str, Any]:
    image_tar = pathlib.Path(image_tar)
    gt_files = _read_image_files(image_tar, "/contruth/gt/")

    components: list[dict] = []
    seen: set[str] = set()

    def add(purl, name, version, layer, evidence, arm, **extra):
        key = (purl, version)
        if key in seen:
            return
        seen.add(key)
        comp = {"purl": purl, "name": name, "version": version,
                "layer_class": layer, "evidence_class": evidence, "arm": arm,
                "confounders": [], "files": []}
        comp.update(extra)
        components.append(comp)

    for path, blob in sorted(gt_files.items()):
        base = path.rsplit("/", 1)[-1]
        if base.endswith(".apt.tsv"):
            for line in blob.decode().splitlines():
                parts = line.split("\t")
                if len(parts) >= 2 and parts[0]:
                    add(f"pkg:deb/debian/{parts[0]}@{parts[1]}", parts[0], parts[1],
                        "L0", "declared_and_manifest", "real")
        elif base.endswith(".apk.tsv"):
            for line in blob.decode().splitlines():
                if "-" in line:
                    nm, _, vr = line.rpartition("-")
                    nm2, _, vr2 = nm.rpartition("-")
                    add(f"pkg:apk/alpine/{nm2}@{vr2}-{vr}", nm2, f"{vr2}-{vr}",
                        "L0", "declared_and_manifest", "real")
        elif base.endswith(".pip.json"):
            try:
                report = json.loads(blob)
            except Exception:
                continue
            for inst in report.get("install", []):
                meta = inst.get("metadata", {})
                nm, vr = meta.get("name"), meta.get("version")
                if nm and vr:
                    add(f"pkg:pypi/{nm.lower().replace('_','-')}@{vr}", nm, vr,
                        "L1", "declared_and_manifest", "real")
        elif base.endswith(".npm.json"):
            try:
                tree = json.loads(blob)
            except Exception:
                continue
            _walk_npm(tree, add)
        elif base.endswith(".manifest.json"):
            for c in json.loads(blob).get("components", []):
                add(c["purl"], c["name"], c["version"], c["layer_class"],
                    c["evidence_class"], c.get("arm", "real"),
                    **{k: v for k, v in c.items()
                       if k not in ("purl", "name", "version", "layer_class",
                                    "evidence_class", "arm")})

    gt = {
        "schema_version": "0.3",
        "image_name": recipe["name"],
        "tier": recipe.get("tier", "?"),
        "source": "real-docker-build (captured from trusted build)",
        "base": {"image": recipe["base"]["image"], "digest": recipe["base"].get("digest")},
        "components": components,
        "closed_world": {
            "asserted": True,
            "note": "captured from package managers during the trusted build; "
                    "includes real transitive resolution",
        },
        "infra_files": [],
        "unattributed_files": [],
        "attribution": {"status": "pending", "method": "build-capture+layer-diff"},
    }

    # Attach file hashes by mapping captured packages to files.
    #  - apt: per-package file lists from `dpkg -L` (captured at build time)
    #  - npm: physical node_modules attribution (also sets L1 vs nested L2)
    #  - pip: dist-info RECORD attribution (precise, from on-disk metadata)
    _attach_apt_files(gt, gt_files)
    fs_hashes, record_blobs = _effective_fs_and_records(image_tar)
    _attach_npm_files(gt, fs_hashes)
    _attach_pip_files(gt, fs_hashes, record_blobs)

    # Apply confounder LABELS (filesystem already tampered during build).
    gt = _apply_confounder_labels(gt, recipe)
    gt["attribution"]["status"] = "complete"
    return gt


def _walk_npm(node: dict, add, layer="L1") -> None:
    # Record every node in the logical tree; physical L1-vs-L2 is decided later
    # by _attach_npm_files based on actual node_modules nesting on disk.
    deps = node.get("dependencies", {})
    for nm, sub in deps.items():
        vr = sub.get("version")
        if vr:
            add(f"pkg:npm/{nm}@{vr}", nm, vr, layer, "declared_and_manifest", "real")
        _walk_npm(sub, add, layer)


def _effective_fs_and_records(image_tar: pathlib.Path) -> tuple[dict[str, str], dict[str, bytes]]:
    """Single pass over the image: return ({path: sha256}, {RECORD-path: bytes}).

    Later layers win; whiteouts honored. RECORD file bytes are retained so pip
    file attribution can use the authoritative dist-info RECORD.
    """
    layer_paths = attribution.read_layer_order(pathlib.Path(image_tar))
    hashes: dict[str, str] = {}
    records: dict[str, bytes] = {}
    with tarfile.open(image_tar, "r") as tf:
        for lp in layer_paths:
            inner = tf.extractfile(tf.getmember(lp))
            with tarfile.open(fileobj=inner, mode="r") as lf:
                for m in lf.getmembers():
                    name = "/" + m.name.lstrip("./")
                    base = name.rsplit("/", 1)[-1]
                    if base == ".wh..wh..opq":
                        pref = name.rsplit("/", 1)[0] + "/"
                        for k in [k for k in hashes if k.startswith(pref)]:
                            del hashes[k]
                        continue
                    if base.startswith(".wh."):
                        hashes.pop(name.replace(".wh.", "", 1), None)
                        continue
                    if m.isfile():
                        f = lf.extractfile(m)
                        if not f:
                            continue
                        data = f.read()
                        hashes[name] = hashlib.sha256(data).hexdigest()
                        if name.endswith(".dist-info/RECORD"):
                            records[name] = data
    return hashes, records


def _attach_npm_files(gt: dict, fs: dict[str, str]) -> None:
    """Attribute files to npm packages by the innermost node_modules segment,
    and promote physically-nested packages from L1 to L2 (bundled interior)."""
    npm = {c["name"]: c for c in gt["components"] if c["purl"].startswith("pkg:npm/")}
    nested: set[str] = set()
    for path, h in fs.items():
        if "/node_modules/" not in path:
            continue
        before, _, after = path.rpartition("/node_modules/")
        seg = after.split("/")[0]
        comp = npm.get(seg)
        if comp is None:
            continue
        comp["files"].append({"path": path, "sha256": h})
        if "/node_modules/" in before:  # another node_modules above -> nested
            nested.add(seg)
    for name in nested:
        npm[name]["layer_class"] = "L2"   # bundled interior, not a top-level dep


def _attach_pip_files(gt: dict, fs: dict[str, str], records: dict[str, bytes]) -> None:
    """Attribute files to pip packages via each dist-info RECORD (authoritative
    file list, relative to the site-packages dir)."""
    def canon(n: str) -> str:
        return n.lower().replace("_", "-")

    pip = {canon(c["name"]): c for c in gt["components"] if c["purl"].startswith("pkg:pypi/")}
    for rec_path, blob in records.items():
        distinfo = rec_path.rsplit("/", 1)[0]               # .../<name>-<ver>.dist-info
        site = distinfo.rsplit("/", 1)[0]                   # .../site-packages root
        name_ver = distinfo.rsplit("/", 1)[1][: -len(".dist-info")]
        pkg = name_ver.rsplit("-", 1)[0]                    # canonical-ish name
        comp = pip.get(canon(pkg))
        if comp is None:
            continue
        for line in blob.decode("utf-8", "replace").splitlines():
            rel = line.split(",", 1)[0].strip()
            if not rel:
                continue
            abspath = site + "/" + rel.lstrip("/")
            comp["files"].append({"path": abspath, "sha256": fs.get(abspath, "")})


def _attach_apt_files(gt: dict, gt_files: dict[str, bytes]) -> None:
    by_name: dict[str, dict] = {}
    for c in gt["components"]:
        by_name.setdefault(c["name"], c)
    for path, blob in gt_files.items():
        if path.endswith(".files.tsv"):
            for line in blob.decode().splitlines():
                pkg, _, fp = line.partition("\t")
                comp = by_name.get(pkg)
                if comp and fp and not fp.endswith("/"):
                    comp["files"].append({"path": fp, "sha256": ""})


def _apply_confounder_labels(gt: dict, recipe: dict) -> dict:
    """Apply the label changes matching the filesystem tampering dockergen baked
    in. Keyed by package NAME (the real build may have renamed recipe ids)."""
    comp_by_recipe_id = {c["id"]: c for c in recipe["components"]}

    def find_real(name):
        # prefer a non-shadow, non-phantom entry when names collide
        cands = [c for c in gt["components"] if c["name"] == name]
        for c in cands:
            if c["evidence_class"] not in ("declared_false",):
                return c
        return cands[0] if cands else None

    for conf in recipe.get("confounders", []):
        ctype = conf["type"]
        if ctype in ("leftover", "duplicate_version", "bundled_so",
                     "nonstandard_prefix", "relocation"):
            # additive / path-only; the captured truth + layer diff already
            # reflect them. (leftover/dupe/bundled appear as extra files or
            # entries; relocation/prefix change paths, not identities.)
            if ctype == "leftover":
                gt["components"].append({
                    "purl": conf["purl"], "name": conf.get("name"),
                    "version": conf.get("version", "0.0.0"),
                    "layer_class": conf.get("layer_class", "L3"),
                    "evidence_class": "manifest_only", "arm": "real",
                    "confounders": ["leftover"], "files": []})
            continue

        rc = comp_by_recipe_id.get(conf.get("target"))
        if not rc:
            continue
        comp = find_real(rc.get("name"))
        if not comp:
            continue

        if ctype == "strip_metadata":
            comp["evidence_class"] = "manifest_only"
            comp.setdefault("confounders", []).append("strip_metadata")
        elif ctype == "falsify_metadata":
            comp["evidence_class"] = "manifest_only"
            comp.setdefault("confounders", []).append("falsify_metadata")
            gt["components"].append({
                "purl": conf["fake_purl"], "name": conf.get("fake_name"),
                "version": conf.get("fake_version", "0.0.0"),
                "layer_class": comp["layer_class"], "evidence_class": "declared_false",
                "arm": comp["arm"], "confounders": ["falsify_metadata:shadow"], "files": []})
        elif ctype == "phantom":
            comp["evidence_class"] = "declared_false"
            comp["files"] = []
            comp.setdefault("confounders", []).append("phantom")
        elif ctype == "vendor":
            gt["components"].append({
                "purl": comp["purl"], "name": comp["name"], "version": comp["version"],
                "layer_class": "L2", "evidence_class": "manifest_only", "arm": comp["arm"],
                "confounders": ["vendor"], "files": []})

    return gt
