"""Scoring: tool SBOM vs ground truth.

Implements design doc §5.7:
  * published normalization relation, scored strict AND lenient
  * per layer x evidence_class x arm precision/recall on names
  * version scored separately: exact / lossy / wrong / absent
  * soundness measured specifically against declared_false phantoms and the
    certified-absent set (closed world)
Output is a capability matrix, never a single number.

Supports CycloneDX and SPDX JSON component extraction. The matcher is
deliberately conservative and its rules are explicit so they can be published
as a standalone, contestable artifact.
"""

from __future__ import annotations

import json
import pathlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any


# --------------------------------------------------------------------------
# Normalization relation (publish this as a standalone artifact; §5.7 / B5)
# --------------------------------------------------------------------------

_DISTRO_SUFFIX = re.compile(r"[-+~].*$")


def norm_name(name: str, lenient: bool) -> str:
    n = (name or "").strip().lower()
    n = n.replace("_", "-")
    if n.startswith("lib") and lenient:
        n = n[3:]
    # strip npm scope for lenient matching
    if lenient and n.startswith("@") and "/" in n:
        n = n.split("/", 1)[1]
    return n


def norm_purl_name(purl: str, lenient: bool) -> str:
    """Extract a comparable name from a purl, dropping namespace under lenient."""
    body = purl.split("@", 1)[0].split("?", 1)[0]
    parts = body.replace("pkg:", "").split("/")
    name = parts[-1]
    return norm_name(name, lenient)


def norm_version(v: str, lenient: bool) -> str:
    v = (v or "").strip()
    if lenient:
        v = _DISTRO_SUFFIX.sub("", v)  # drop distro epoch/revision suffixes
    return v


# --------------------------------------------------------------------------
# Tool SBOM parsing
# --------------------------------------------------------------------------


@dataclass
class ToolComponent:
    name: str
    version: str
    purl: str = ""


def parse_tool_sbom(path: pathlib.Path) -> list[ToolComponent]:
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    if "components" in doc or doc.get("bomFormat") == "CycloneDX":
        return _parse_cyclonedx(doc)
    if "packages" in doc or "spdxVersion" in doc:
        return _parse_spdx(doc)
    raise ValueError(f"unrecognized SBOM format: {path}")


def _parse_cyclonedx(doc: dict) -> list[ToolComponent]:
    out = []
    for c in doc.get("components", []):
        out.append(
            ToolComponent(
                name=c.get("name", ""),
                version=c.get("version", ""),
                purl=c.get("purl", ""),
            )
        )
    return out


def _parse_spdx(doc: dict) -> list[ToolComponent]:
    out = []
    for p in doc.get("packages", []):
        purl = ""
        for ref in p.get("externalRefs", []):
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator", "")
        out.append(
            ToolComponent(
                name=p.get("name", ""),
                version=p.get("versionInfo", ""),
                purl=purl,
            )
        )
    return out


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------

VERSION_EXACT = "exact"
VERSION_LOSSY = "lossy"
VERSION_WRONG = "wrong"
VERSION_ABSENT = "absent"


@dataclass
class CellScore:
    tp: int = 0
    fn: int = 0
    version_breakdown: dict[str, int] = field(
        default_factory=lambda: defaultdict(int)
    )

    def precision_recall(self, fp_shared: int) -> tuple[float, float]:
        recall = self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 1.0
        prec = self.tp / (self.tp + fp_shared) if (self.tp + fp_shared) else 1.0
        return prec, recall


def _tool_name_key(tc: ToolComponent, lenient: bool) -> str:
    if tc.purl:
        return norm_purl_name(tc.purl, lenient)
    return norm_name(tc.name, lenient)


def _classify_version(gt_v: str, tool_v: str, lenient: bool) -> str:
    if not tool_v:
        return VERSION_ABSENT
    if norm_version(gt_v, lenient=False) == norm_version(tool_v, lenient=False):
        return VERSION_EXACT
    if norm_version(gt_v, lenient=True) == norm_version(tool_v, lenient=True):
        return VERSION_LOSSY
    if gt_v and tool_v and tool_v in gt_v or gt_v in tool_v:
        return VERSION_LOSSY
    return VERSION_WRONG


def score(
    gt: dict[str, Any],
    tool_components: list[ToolComponent],
    lenient: bool,
) -> dict[str, Any]:
    """Score one tool SBOM against one image's ground truth."""
    # Build a multiset of tool names for matching.
    tool_by_name: dict[str, list[ToolComponent]] = defaultdict(list)
    for tc in tool_components:
        tool_by_name[_tool_name_key(tc, lenient)].append(tc)

    cells: dict[tuple, CellScore] = defaultdict(CellScore)
    matched_tool_keys: set[int] = set()  # id() of consumed tool components

    reals = [c for c in gt["components"] if c["evidence_class"] != "declared_false"]
    phantoms = [c for c in gt["components"] if c["evidence_class"] == "declared_false"]

    # --- Pass 1: real components. A tool entry counts as finding a real
    # component only if the name matches AND the version is compatible
    # (exact/lossy). A name match with a wrong version is NOT evidence the tool
    # found this component (it may be reporting a phantom instead), so we leave
    # it unconsumed for pass 2 / FP accounting. ---
    for comp in reals:
        cell = (comp["layer_class"], comp["evidence_class"], comp["arm"])
        key = norm_purl_name(comp["purl"], lenient)
        hit = None
        hit_vclass = None
        for tc in tool_by_name.get(key, []):
            if id(tc) in matched_tool_keys:
                continue
            vclass = _classify_version(comp["version"], tc.version, lenient)
            if vclass in (VERSION_EXACT, VERSION_LOSSY):
                hit, hit_vclass = tc, vclass
                break
        if hit is not None:
            matched_tool_keys.add(id(hit))
            cells[cell].tp += 1
            cells[cell].version_breakdown[hit_vclass] += 1
        else:
            cells[cell].fn += 1

    # --- Pass 2: phantoms (declared_false). A sound tool reports nothing here.
    # An unconsumed tool entry matching the phantom's declared name+version is a
    # soundness failure (the tool was fooled by falsified/leftover metadata). ---
    phantom_hits = 0
    phantom_total = len(phantoms)
    for comp in phantoms:
        key = norm_purl_name(comp["purl"], lenient)
        for tc in tool_by_name.get(key, []):
            if id(tc) in matched_tool_keys:
                continue
            vclass = _classify_version(comp["version"], tc.version, lenient)
            if vclass in (VERSION_EXACT, VERSION_LOSSY):
                phantom_hits += 1
                matched_tool_keys.add(id(tc))
                break

    # Unconsumed tool components = candidate false positives. We separate those
    # that match the certified-absent set (clear FP) from base-image / runtime
    # components we did not model (reported as `unmodeled`, not counted as FP).
    gt_names = {norm_purl_name(c["purl"], lenient) for c in gt["components"]}
    fp = 0
    unmodeled = 0
    for tc in tool_components:
        if id(tc) in matched_tool_keys:
            continue
        k = _tool_name_key(tc, lenient)
        if k in gt_names:
            # name known to GT but version/instance didn't match a real entry
            fp += 1
        else:
            unmodeled += 1

    # Assemble per-cell P/R. FP is shared across cells (can't be attributed to a
    # layer), so we report it once at image level and also a conservative
    # per-cell precision using shared FP.
    matrix = {}
    for cell, cs in cells.items():
        prec, recall = cs.precision_recall(fp)
        matrix["/".join(cell)] = {
            "tp": cs.tp,
            "fn": cs.fn,
            "recall": round(recall, 4),
            "precision_with_shared_fp": round(prec, 4),
            "version": dict(cs.version_breakdown),
        }

    return {
        "image": gt["image_name"],
        "tier": gt["tier"],
        "matching": "lenient" if lenient else "strict",
        "matrix": matrix,
        "soundness": {
            "phantoms_total": phantom_total,
            "phantoms_reported": phantom_hits,
            "phantom_fp_rate": round(phantom_hits / phantom_total, 4)
            if phantom_total
            else 0.0,
        },
        "false_positives": fp,
        "unmodeled_reported": unmodeled,
    }


def score_both(gt: dict[str, Any], tool_components: list[ToolComponent]) -> dict:
    return {
        "strict": score(gt, tool_components, lenient=False),
        "lenient": score(gt, tool_components, lenient=True),
    }


# --------------------------------------------------------------------------
# Corpus-level aggregation: mean recall per cell across all images, per tool.
# --------------------------------------------------------------------------

def aggregate_corpus(corpus_dir, image_names: list[str], tools: list[str]) -> dict:
    import json as _json
    import pathlib as _pl
    from collections import defaultdict

    corpus_dir = _pl.Path(corpus_dir)
    recall_acc: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    phantom_acc: dict[str, list] = defaultdict(list)

    for name in image_names:
        d = corpus_dir / name
        gtp = d / "gt_final.json"
        if not gtp.exists():
            continue
        gt = _json.loads(gtp.read_text())
        for tool in tools:
            if tool == "refparse":
                from . import refparse as _rp
                raw = _rp.catalog_image(d / "image.tar")
                comps = [ToolComponent(c["name"], c["version"], c.get("purl", "")) for c in raw]
            else:
                sp = d / f"{tool}.json"
                if not sp.exists():
                    continue
                comps = parse_tool_sbom(sp)
            s = score(gt, comps, lenient=False)
            for cell, v in s["matrix"].items():
                recall_acc[tool][cell].append(v["recall"])
            phantom_acc[tool].append(s["soundness"]["phantom_fp_rate"])

    mean_recall = {
        tool: {cell: round(sum(v) / len(v), 4) for cell, v in cells.items() if v}
        for tool, cells in recall_acc.items()
    }
    mean_phantom = {
        tool: round(sum(v) / len(v), 4) for tool, v in phantom_acc.items() if v
    }
    return {
        "n_images": len(image_names),
        "tools": tools,
        "mean_recall": mean_recall,
        "mean_phantom_fp_rate": mean_phantom,
    }
