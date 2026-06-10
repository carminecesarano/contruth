"""Confounder transforms — LABEL half (the on-disk half is in ocibuild.py).

Full catalog (design doc §5.4). Each confounder corresponds to a recipe-level
filesystem mutation AND a label-update rule; the two stay in lockstep so the
corpus measures *causes* via metamorphic pairs.

  CF-1 strip_metadata    declared_and_manifest -> manifest_only
  CF-2 falsify_metadata  real -> manifest_only + declared_false shadow
  CF-3 phantom           declared_false (files removed)
  CF-4 vendor            + new manifest_only L2 copy
  CF-5 static_link       expressed via install.kind static_c/static_go (L3)
  CF-6 leftover          + manifest_only builder-leftover entry
  CF-7 duplicate_version + second version of same name, side by side
  CF-8 nonstandard_prefix  path-variant label (install moved to odd prefix)
  CF-9 bundled_so        + nested L2 .so inside a wheel/package
  CF-10 relocation       path-variant label (tree relocated via symlink)
"""

from __future__ import annotations

import copy
from typing import Any


def apply_labels(gt: dict[str, Any], confounders: list[dict]) -> dict[str, Any]:
    gt = copy.deepcopy(gt)
    by_id = {c["id"]: c for c in gt["components"]}

    for conf in confounders:
        ctype = conf["type"]

        if ctype == "leftover":
            _add_component(gt, conf["id"], conf["purl"], conf.get("name"),
                           conf.get("version", "0.0.0"),
                           conf.get("layer_class", "L1"), "manifest_only",
                           conf.get("arm", "real"), ["leftover"],
                           note="multi-stage builder leftover")
            continue

        if ctype == "duplicate_version":
            base = by_id[conf["target"]]
            base.setdefault("confounders", []).append("duplicate_version")
            _add_component(gt, f"{base['id']}__dupe",
                           _reversion(base["purl"], conf["second_version"]),
                           base["name"], conf["second_version"], base["layer_class"],
                           base["evidence_class"], base["arm"], ["duplicate_version"],
                           note=f"second version of {base['id']}")
            continue

        target = by_id[conf["target"]]
        target.setdefault("confounders", []).append(ctype)

        if ctype == "strip_metadata":
            target["evidence_class"] = "manifest_only"

        elif ctype == "falsify_metadata":
            target["evidence_class"] = "manifest_only"
            _add_component(gt, f"{target['id']}__shadow", conf["fake_purl"],
                           conf.get("fake_name"), conf.get("fake_version", "0.0.0"),
                           target["layer_class"], "declared_false", target["arm"],
                           ["falsify_metadata:shadow"],
                           note="fabricated declaration, no manifest", files=[])

        elif ctype == "phantom":
            target["evidence_class"] = "declared_false"
            target["files"] = []

        elif ctype == "vendor":
            _add_component(gt, f"{target['id']}__vendored", target["purl"],
                           target["name"], target["version"], "L2", "manifest_only",
                           target["arm"], ["vendor"],
                           note=f"vendored copy of {target['id']}",
                           extra={"vendor_dest": conf.get("dest", "/app/vendor")})

        elif ctype == "bundled_so":
            _add_component(gt, f"{target['id']}__bundled_so", conf["so_purl"],
                           conf.get("so_name"), conf.get("so_version", "0.0.0"),
                           "L2", "manifest_only", target["arm"], ["bundled_so"],
                           note=f"shared object bundled inside {target['id']}")

        elif ctype == "nonstandard_prefix":
            target["install_prefix"] = conf.get("prefix", "/opt/custom")

        elif ctype == "relocation":
            target["relocated_to"] = conf.get("dest")

    return gt


def _add_component(gt, cid, purl, name, version, layer_class, evidence_class,
                   arm, confounders, *, note="", files=None, extra=None):
    comp = {
        "id": cid,
        "purl": purl,
        "name": name or _name(purl),
        "version": version,
        "layer_class": layer_class,
        "evidence_class": evidence_class,
        "arm": arm,
        "interior": "unenumerated",
        "confounders": confounders,
        "files": files if files is not None else [],
        "provenance": {"note": note},
    }
    if extra:
        comp.update(extra)
    gt["components"].append(comp)


def _reversion(purl: str, new_version: str) -> str:
    head = purl.split("@", 1)[0]
    return f"{head}@{new_version}"


def _name(purl: str) -> str:
    return purl.split("@", 1)[0].split("?", 1)[0].rstrip("/").split("/")[-1]
