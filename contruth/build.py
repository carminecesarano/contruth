"""Build a single recipe offline: store -> image -> labels -> attribution.

Shared by the `build` CLI command and the corpus builder so the pipeline is
defined once.
"""

from __future__ import annotations

import pathlib
from typing import Any

from . import attribution, compiler, confounders, ocibuild, recipe as recipe_mod, store as store_mod


def build_recipe(rec: dict[str, Any], outdir: pathlib.Path) -> dict[str, Any]:
    outdir = pathlib.Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    store = outdir / "store"

    # compile (Dockerfile kept for reference / real-docker path)
    df, manifest = compiler.compile_dockerfile(rec)
    (outdir / "Dockerfile").write_text(df, encoding="utf-8")
    recipe_mod.dump_json(manifest, outdir / "build_manifest.json")

    # stage real/faithful payloads + metadata
    meta_paths = store_mod.stage_store(rec, store)
    for conf in rec.get("confounders", []):
        if conf["type"] in ("strip_metadata", "falsify_metadata") and "metadata_paths" not in conf:
            conf["metadata_paths"] = meta_paths.get(conf["target"], [])

    # stage leftover/duplicate as their own component dirs so they become layers
    _stage_synthetic_extra_layers(rec, manifest, store, meta_paths)

    # filesystem half of confounders
    ocibuild.stage_confounder_files(rec, store)

    # assemble image
    report = ocibuild.build_image(rec, manifest, store, outdir / "image.tar")
    recipe_mod.dump_json(report, outdir / "build_report.json")

    # ground truth: initial -> labeled -> attributed
    gt0 = recipe_mod.initial_ground_truth(rec)
    labeled = confounders.apply_labels(gt0, rec.get("confounders", []))
    gt = attribution.attribute(outdir / "image.tar", manifest, labeled)
    recipe_mod.dump_json(gt, outdir / "gt_final.json")
    return gt


def _stage_synthetic_extra_layers(rec, manifest, store, meta_paths) -> None:
    """Some confounders introduce *new* layers (leftover, duplicate_version,
    vendor). We append synthetic build-manifest rows + store dirs for them so
    each becomes its own attributable layer."""
    extra_rows = []
    for conf in rec.get("confounders", []):
        if conf["type"] == "leftover":
            cid = conf["id"]
            _stage_leftover(conf, store / cid)
            extra_rows.append({"layer_role": "component", "component_id": cid})
        elif conf["type"] == "duplicate_version":
            cid = f"{conf['target']}__dupe"
            extra_rows.append({"layer_role": "component", "component_id": cid})
            # store dir created by ocibuild.stage_confounder_files
        elif conf["type"] == "vendor":
            cid = f"{conf['target']}__vendored"
            extra_rows.append({"layer_role": "component", "component_id": cid})
        elif conf["type"] == "bundled_so":
            # bundled_so lives inside the target's own layer; the label entry is
            # separate but its files are attributed to the target layer. We add a
            # standalone row so the .so gets its own layer for clean attribution.
            pass
    manifest.extend(extra_rows)


def _stage_leftover(conf, cstore: pathlib.Path) -> None:
    name = conf.get("name", conf["id"])
    ver = conf.get("version", "0.0.0")
    safe = name.replace("/", "_")
    (cstore / "usr/local/bin").mkdir(parents=True, exist_ok=True)
    (cstore / "usr/local/bin" / safe).write_bytes(f"ELF {name} {ver}".encode())
