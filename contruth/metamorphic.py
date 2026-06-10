"""Metamorphic analysis: isolate the causal effect of each confounder.

For each (treatment, baseline) pair that differs by exactly known confounder(s),
we diff a tool's per-cell recall/soundness between baseline and treatment. This
attributes capability loss to specific confounders — something differential
analysis on wild images cannot do (design doc §4.2 item 3, §5.7).
"""

from __future__ import annotations

import json
import pathlib
from collections import defaultdict
from typing import Any

from . import refparse, scorer


def score_tool_on_image(image_dir: pathlib.Path, tool: str) -> dict:
    """Score one tool on one built image. 'refparse' uses the built-in reference
    cataloger; otherwise expects <tool>.json in image_dir."""
    image_dir = pathlib.Path(image_dir)
    gt = json.loads((image_dir / "gt_final.json").read_text())
    if tool == "refparse":
        comps_raw = refparse.catalog_image(image_dir / "image.tar")
        comps = [scorer.ToolComponent(c["name"], c["version"], c.get("purl", "")) for c in comps_raw]
    else:
        comps = scorer.parse_tool_sbom(image_dir / f"{tool}.json")
    return scorer.score_both(gt, comps)


def _recall_map(score_strict: dict) -> dict[str, float]:
    return {cell: v["recall"] for cell, v in score_strict["matrix"].items()}


def analyze_pairs(
    corpus_dir: pathlib.Path,
    pairs: list[dict],
    tools: list[str],
) -> dict[str, Any]:
    """Compute per-confounder deltas. Only order-1 pairs give a clean single-
    confounder attribution; higher orders are reported separately as interaction
    effects."""
    corpus_dir = pathlib.Path(corpus_dir)
    # cache scores per (image, tool)
    cache: dict[tuple, dict] = {}

    def get(name, tool):
        key = (name, tool)
        if key not in cache:
            cache[key] = score_tool_on_image(corpus_dir / name, tool)
        return cache[key]

    # per confounder: list of recall deltas across cells (treatment - baseline)
    single: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    soundness_hits: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    interactions: list[dict] = []

    for pair in pairs:
        for tool in tools:
            try:
                t = get(pair["treatment"], tool)["strict"]
                b = get(pair["baseline"], tool)["strict"]
            except FileNotFoundError:
                continue
            tr, br = _recall_map(t), _recall_map(b)
            cells = set(tr) | set(br)
            if pair["order"] == 1:
                ctype = pair["confounders"][0]
                for cell in cells:
                    d = tr.get(cell, 1.0) - br.get(cell, 1.0)
                    single[ctype][f"{tool}:{cell}"].append(d)
                # soundness effect (phantom FP introduced by this confounder)
                dphantom = t["soundness"]["phantom_fp_rate"] - b["soundness"]["phantom_fp_rate"]
                soundness_hits[ctype][tool].append(dphantom)
            else:
                interactions.append({
                    "treatment": pair["treatment"], "tool": tool,
                    "confounders": pair["confounders"],
                    "phantom_fp_delta": t["soundness"]["phantom_fp_rate"]
                    - b["soundness"]["phantom_fp_rate"],
                })

    def summarize(dd):
        return {
            ctype: {k: round(sum(v) / len(v), 4) for k, v in cells.items() if v}
            for ctype, cells in dd.items()
        }

    return {
        "single_confounder_recall_delta": summarize(single),
        "single_confounder_soundness_delta": {
            ctype: {tool: round(sum(v) / len(v), 4) for tool, v in tools_.items() if v}
            for ctype, tools_ in soundness_hits.items()
        },
        "interaction_effects": interactions,
        "n_pairs": len(pairs),
        "tools": tools,
    }
