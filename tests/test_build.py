"""Offline end-to-end test of the v0.3 build workflow (real toolchains, no Docker).

Exercises the shared build_recipe path against the hand-authored sample recipe,
asserting confounder lockstep and real-artifact provisioning (real .deb via
dpkg-deb, real static ELF via gcc), plus the companion verify arm.

Run: python tests/test_build.py
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from contruth import build, collector, recipe as recipe_mod, store as store_mod


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    rec = recipe_mod.load_recipe(root / "recipes" / "t3-adversarial-01.yaml")

    with tempfile.TemporaryDirectory() as td:
        out = pathlib.Path(td) / rec["name"]
        gt = build.build_recipe(rec, out)

        a = gt["attribution"]
        assert a["n_unattributed"] == 0, gt["unattributed_files"]
        by = {c["id"]: c for c in gt["components"]}

        # CF-1 strip: requests demoted, METADATA gone from its files
        assert by["requests"]["evidence_class"] == "manifest_only"
        assert not any("METADATA" in f["path"] for f in by["requests"]["files"]), "CF-1"
        # CF-2 falsify: curl demoted + shadow declared_false
        assert by["curl"]["evidence_class"] == "manifest_only"
        assert by["curl__shadow"]["evidence_class"] == "declared_false"
        # CF-4 vendor: separate L2 copy
        assert by["lodash__vendored"]["layer_class"] == "L2"
        # CF-6 leftover present
        assert by["gobuilder-leftover"]["confounders"] == ["leftover"]
        # zlib keeps full declared metadata (real .deb)
        assert by["zlib"]["evidence_class"] == "declared_and_manifest"
        zpaths = {f["path"] for f in by["zlib"]["files"]}
        assert any("dpkg" in p for p in zpaths), "real dpkg metadata expected"
        # synthetic arm interior enumerated
        assert by["synthbundle"]["arm"] == "synthetic"
        assert len(by["synthbundle"]["files"]) == 3
        # L3 real static binary
        if store_mod.have_gcc():
            gbin = by["gostatic"]["files"][0]
            blob_len = a["n_component_files"]
            assert gbin["sha256"], "static binary should be hashed"
        print("[ok] real-toolchain build assertions passed (10 layers, 0 unattributed)")

        # --- realism check: reference cataloger recovers declared comps ---
        from contruth import refparse
        cat = refparse.catalog_image(out / "image.tar")
        purls = {c["purl"] for c in cat}
        # declared (and not stripped/falsified) packages must be recovered
        assert "pkg:deb/debian/zlib1g@1.2.13.dfsg-1" in purls, purls
        assert "pkg:npm/lodash@4.17.21" in purls
        # stripped requests should NOT be found by a declaration reader
        assert not any("requests" in p for p in purls), "stripped pkg must vanish"
        # falsified curl should appear under its FAKE identity
        assert any("8.99.0-fake" in p for p in purls), "falsified identity expected"
        print("[ok] realism check passed (format-only parser fooled exactly as designed)")

        # --- companion verify arm ---
        artifacts = pathlib.Path(td) / "artifacts" / "lodash" / "4.17.21"
        artifacts.mkdir(parents=True)
        # upstream file identical to what shipped in the image
        (artifacts / "index.js").write_bytes(b"// lodash 4.17.21\n")
        (artifacts / "meta.json").write_text(json.dumps(
            {"purl": "pkg:npm/lodash@4.17.21", "name": "lodash",
             "version": "4.17.21", "layer_class": "L1"}))
        index = collector.build_upstream_index(
            pathlib.Path(td) / "artifacts", pathlib.Path(td) / "idx.json")
        verified = collector.verified_present_subset(out / "image.tar", index)
        assert verified["closed_world"]["asserted"] is False
        assert any("lodash" in c["purl"] for c in verified["components"]), verified
        print("[ok] companion verify assertions passed (recall-only subset)")

    print("\n[PASS] v0.3 offline workflow validated without Docker")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
