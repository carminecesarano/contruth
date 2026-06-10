"""Corpus-level integration test (no Docker).

Generates a small grid corpus, builds every image with real toolchains,
verifies closed-world holds across the whole dataset, and checks that
metamorphic analysis attributes soundness failures to the correct confounders.

Run: python tests/test_corpus.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from contruth import build, corpus, metamorphic, recipe as recipe_mod, refparse, scorer


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        out = pathlib.Path(td)
        recipes, pairs = corpus.generate_corpus(
            ecosystems=["debian"], tiers=["T0", "T1", "T2", "T3"], max_combo_order=2
        )
        # sanity: tiers represented, pairs link to baselines
        names = {r["name"] for r in recipes}
        tiers_present = {r["tier"] for r in recipes}
        assert "T0" in tiers_present and "T3" in tiers_present, tiers_present
        for p in pairs:
            assert p["baseline"] in names and p["treatment"] in names

        # build all
        built = 0
        for rec in recipes:
            gt = build.build_recipe(rec, out / rec["name"])
            assert gt["attribution"]["n_unattributed"] == 0, (
                rec["name"], gt["unattributed_files"])
            built += 1
        assert built == len(recipes)
        print(f"[ok] built {built} images, 0 unattributed across the corpus")

        # reference SBOMs
        for rec in recipes:
            d = out / rec["name"]
            cat = refparse.catalog_image(d / "image.tar")
            refparse.write_cyclonedx(cat, d / "refparse.json")

        # corpus capability aggregate
        agg = scorer.aggregate_corpus(out, [r["name"] for r in recipes], ["refparse"])
        rr = agg["mean_recall"]["refparse"]
        # a declaration reader: perfect on declared_and_manifest, blind elsewhere
        assert rr.get("L0/declared_and_manifest/real") == 1.0, rr
        assert rr.get("L1/declared_and_manifest/real") == 1.0, rr
        assert rr.get("L2/manifest_only/synthetic", 0.0) == 0.0, rr
        assert rr.get("L3/manifest_only/real", 0.0) == 0.0, rr
        print("[ok] corpus capability matrix matches declaration-reader profile")

        # metamorphic causal attribution
        meta = metamorphic.analyze_pairs(out, pairs, ["refparse"])
        snd = meta["single_confounder_soundness_delta"]
        # falsify_metadata and phantom must introduce phantom FPs; clean
        # layout-only confounders must NOT
        assert snd.get("falsify_metadata", {}).get("refparse", 0) > 0, snd
        assert snd.get("phantom", {}).get("refparse", 0) > 0, snd
        for benign in ("nonstandard_prefix", "relocation", "duplicate_version", "vendor"):
            assert snd.get(benign, {}).get("refparse", 0) == 0, (benign, snd)
        print("[ok] metamorphic analysis isolated soundness failures to CF-2/CF-3")

    print("\n[PASS] corpus workflow validated without Docker")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
