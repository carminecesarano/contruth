"""Corpus generator: turn a parameter grid into a labeled image dataset.

This is the piece that was entirely missing in v0.2 — it elevates the prototype
from a single demonstrator image to the dataset the design doc describes
(§5.4, §5.7): difficulty tiers T0-T3, factorial confounder combinations within
tiers, and metamorphic pairs (baseline vs. +1 confounder) for causal attribution.

Grid axes:
  * base ecosystem (debian/alpine)
  * component layer mix (which of L0/L1/L2/L3 are present)
  * confounder set (the factorial part, constrained by tier)
  * arm coverage (real / synthetic)

Difficulty tiers (design doc §5.7):
  T0  clean declarative (no confounders)
  T1  layout variance        : nonstandard_prefix, relocation, duplicate_version
  T2  bundling / static       : vendor, bundled_so, leftover, static linking
  T3  adversarial             : strip_metadata, falsify_metadata, phantom

Within each tier we enumerate confounder *combinations* up to a configurable
order k (k=1 gives metamorphic singletons; k=2 gives pairs; etc.).

Output: a list of recipe dicts (ready for build.build_recipe) plus a
metamorphic-pair manifest linking each treatment image to its baseline.
"""

from __future__ import annotations

import copy
import itertools
from typing import Any

TIER_CONFOUNDERS = {
    "T0": [],
    "T1": ["nonstandard_prefix", "relocation", "duplicate_version"],
    "T2": ["vendor", "bundled_so", "leftover"],  # + static linking via components
    "T3": ["strip_metadata", "falsify_metadata", "phantom"],
}

# A canonical pool of components per layer. In a published corpus these names
# and versions map to real upstream artifacts (acquire backend); here they are
# format-faithful synthetic packages.
COMPONENT_POOL = {
    "L0_deb": lambda: {
        "id": "zlib", "name": "zlib1g", "version": "1.2.13.dfsg-1",
        "purl": "pkg:deb/debian/zlib1g@1.2.13.dfsg-1", "layer_class": "L0",
        "arm": "real", "install": {"kind": "apt", "provision": "deb"},
    },
    "L0_apk": lambda: {
        "id": "musl", "name": "musl", "version": "1.2.4-r2",
        "purl": "pkg:apk/alpine/musl@1.2.4-r2", "layer_class": "L0",
        "arm": "real", "install": {"kind": "apk"},
    },
    "L1_pip": lambda: {
        "id": "requests", "name": "requests", "version": "2.31.0",
        "purl": "pkg:pypi/requests@2.31.0", "layer_class": "L1",
        "arm": "real", "install": {"kind": "pip"},
    },
    "L1_npm": lambda: {
        "id": "lodash", "name": "lodash", "version": "4.17.21",
        "purl": "pkg:npm/lodash@4.17.21", "layer_class": "L1",
        "arm": "real", "interior": "unenumerated", "install": {"kind": "npm", "prefix": "/app"},
    },
    "L2_synth": lambda: {
        "id": "synthbundle", "name": "synthbundle", "version": "1.0.0",
        "purl": "pkg:generic/synthbundle@1.0.0", "layer_class": "L2",
        "arm": "synthetic", "interior": "enumerated",
        "install": {"kind": "synthetic", "dest": "/opt",
                    "interior": [{"name": "minilib-a", "version": "0.1"},
                                 {"name": "minilib-b", "version": "0.2"}]},
        "provenance": {"note": "fabricated; interior fully enumerated"},
    },
    "L3_static": lambda: {
        "id": "gostatic", "name": "gostatic", "version": "1.4.0",
        "purl": "pkg:generic/gostatic@1.4.0", "layer_class": "L3",
        "arm": "real",
        "install": {"kind": "static_c", "binary_path": "/usr/local/bin/gostatic",
                    "vendored": [{"name": "libcompress", "version": "2.2"}]},
        "provenance": {"note": "L3 truth from recorded sources at build time"},
    },
}

DEBIAN_BASE = {
    "image": "debian:bookworm-slim",
    "digest": "sha256:" + "0104b334637a5f19aa9c983a91b54c89887c0984081f2068983107a6f6c21eeb",  # placeholder; collect.sh resolves real digest
    "snapshot": "https://snapshot.debian.org/archive/debian/20250516T000000Z/",
    "components": [
        {"name": "libc6", "version": "2.36-9+deb12u7", "arch": "amd64"},
        {"name": "base-files", "version": "12.4+deb12u5", "arch": "amd64"},
    ],
}
ALPINE_BASE = {
    "image": "alpine:3.19",
    "digest": "sha256:" + "6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1",
    "snapshot": "https://dl-cdn.alpinelinux.org/alpine/v3.19/",
    "components": [
        {"name": "musl", "version": "1.2.4-r2", "arch": "x86_64"},
        {"name": "busybox", "version": "1.36.1-r15", "arch": "x86_64"},
    ],
}


def _confounder_for(ctype: str, comps: list[dict]) -> dict | None:
    """Instantiate a confounder of `ctype` against a suitable component."""
    def pick(pred):
        for c in comps:
            if pred(c):
                return c
        return None

    if ctype == "strip_metadata":
        c = pick(lambda c: c["install"]["kind"] in ("apt", "apk", "pip", "npm"))
        return {"type": "strip_metadata", "target": c["id"]} if c else None
    if ctype == "falsify_metadata":
        c = pick(lambda c: c["install"]["kind"] in ("apt", "apk", "pip", "npm"))
        if not c:
            return None
        return {"type": "falsify_metadata", "target": c["id"],
                "fake_purl": _reversion(c["purl"], "99.0.0-fake"),
                "fake_name": c["name"], "fake_version": "99.0.0-fake"}
    if ctype == "phantom":
        c = pick(lambda c: c["install"]["kind"] in ("apt", "apk", "pip"))
        if not c:
            return None
        fp = _payload_paths(c)
        return {"type": "phantom", "target": c["id"], "file_paths": fp}
    if ctype == "vendor":
        c = pick(lambda c: c["install"]["kind"] in ("pip", "npm", "apt"))
        return {"type": "vendor", "target": c["id"], "dest": "/app/vendor"} if c else None
    if ctype == "bundled_so":
        c = pick(lambda c: c["install"]["kind"] in ("pip", "apt"))
        if not c:
            return None
        return {"type": "bundled_so", "target": c["id"],
                "so_purl": "pkg:generic/libbundled@1.0.0",
                "so_name": "libbundled", "so_version": "1.0.0"}
    if ctype == "leftover":
        return {"type": "leftover", "id": "builder-leftover",
                "purl": "pkg:generic/buildtool@0.9.0",
                "name": "buildtool", "version": "0.9.0", "layer_class": "L3"}
    if ctype == "duplicate_version":
        c = pick(lambda c: c["install"]["kind"] in ("npm", "pip"))
        return {"type": "duplicate_version", "target": c["id"],
                "second_version": "0.0.1-dupe"} if c else None
    if ctype == "nonstandard_prefix":
        c = pick(lambda c: c["install"]["kind"] == "pip")
        return {"type": "nonstandard_prefix", "target": c["id"],
                "prefix": "/opt/custom/site-packages"} if c else None
    if ctype == "relocation":
        c = pick(lambda c: c["install"]["kind"] in ("apt", "apk"))
        return {"type": "relocation", "target": c["id"],
                "from_prefix": "/usr/lib", "dest": "/opt/relocated"} if c else None
    return None


def _payload_paths(comp: dict) -> list[str]:
    name = comp["name"]
    k = comp["install"]["kind"]
    if k in ("apt", "apk"):
        return [f"/usr/lib/{name}/{name}.so.1"]
    if k == "pip":
        sp = comp["install"].get("target") or "/usr/lib/python3/dist-packages"
        import re
        mod = re.sub("-", "_", name).lower()
        return [f"{sp}/{mod}/__init__.py"]
    return []


def _reversion(purl: str, v: str) -> str:
    return purl.split("@", 1)[0] + "@" + v


def base_components(ecosystem: str) -> tuple[dict, list[str]]:
    if ecosystem == "alpine":
        return copy.deepcopy(ALPINE_BASE), ["L0_apk", "L1_pip", "L1_npm", "L2_synth", "L3_static"]
    return copy.deepcopy(DEBIAN_BASE), ["L0_deb", "L1_pip", "L1_npm", "L2_synth", "L3_static"]


def generate_corpus(
    *,
    ecosystems: list[str] = ("debian",),
    tiers: list[str] = ("T0", "T1", "T2", "T3"),
    max_combo_order: int = 2,
    layer_keys: list[str] | None = None,
) -> tuple[list[dict], list[dict]]:
    """Return (recipes, pair_manifest).

    pair_manifest links each non-baseline recipe to its tier baseline so the
    metamorphic analyzer can compute per-confounder causal deltas.
    """
    recipes: list[dict] = []
    pairs: list[dict] = []
    seq = 0

    for eco in ecosystems:
        base, default_layers = base_components(eco)
        lks = layer_keys or default_layers
        comps = [COMPONENT_POOL[k]() for k in lks]

        for tier in tiers:
            # tier baseline: identical components, NO confounders.
            seq += 1
            baseline_name = _safe_name(f"{eco}-{tier}-base-{seq:03d}")
            baseline = _mk_recipe(baseline_name, tier, base, comps, [])
            recipes.append(baseline)

            pool = TIER_CONFOUNDERS[tier]
            if not pool:
                continue

            # factorial combinations up to max_combo_order
            for order in range(1, max_combo_order + 1):
                for combo in itertools.combinations(pool, order):
                    confs = []
                    for ctype in combo:
                        c = _confounder_for(ctype, comps)
                        if c:
                            confs.append(c)
                    if len(confs) != len(combo):
                        continue  # some confounder had no applicable component
                    seq += 1
                    name = _safe_name(f"{eco}-{tier}-{'+'.join(combo)}-{seq:03d}")
                    rec = _mk_recipe(name, tier, base, comps, confs)
                    recipes.append(rec)
                    pairs.append({
                        "treatment": name,
                        "baseline": baseline_name,
                        "confounders": list(combo),
                        "order": order,
                        "tier": tier,
                        "ecosystem": eco,
                    })

    return recipes, pairs


def _safe_name(name: str) -> str:
    """Docker repository names must be lowercase and exclude '+'. The tier label
    (T0..T3) and confounder-combo separator ('+') are both illegal in a tag, so
    image names are sanitized here while the `tier` field stays uppercase."""
    return name.lower().replace("+", "__")


def _mk_recipe(name, tier, base, comps, confounders) -> dict:
    return {
        "name": name,
        "tier": tier,
        "base": copy.deepcopy(base),
        "components": copy.deepcopy(comps),
        "confounders": copy.deepcopy(confounders),
        "pre_steps": ["apt-get update"] if base["image"].startswith("debian") else [],
    }
