"""CONTRUTH: controlled-construction ground truth for SBOM generator evaluation.

Construction arm (offline, no Docker): recipe/corpus -> store -> image -> GT.
Companion arm (real images): pull -> verified-present subset (recall-only).
"""

from . import (
    attribution,
    build,
    collector,
    compiler,
    confounders,
    corpus,
    dockergen,
    formats,
    metamorphic,
    ocibuild,
    realtruth,
    recipe,
    refparse,
    scorer,
    store,
)

__all__ = [
    "attribution", "build", "collector", "compiler", "confounders",
    "corpus", "dockergen", "formats", "metamorphic", "ocibuild", "realtruth", "recipe",
    "refparse", "scorer", "store",
]
__version__ = "0.4.0"
