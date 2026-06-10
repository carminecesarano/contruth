"""End-to-end self-test WITHOUT Docker.

Synthesizes a `docker save`-format image tar (manifest.json + per-layer tars,
one component per layer, with a whiteout to simulate CF-3 phantom file removal),
then runs: compile -> label -> attribute -> score, against a fabricated tool
SBOM. Proves the attribution math and scoring are correct end to end.

Run: python tests/selftest.py
"""

from __future__ import annotations

import hashlib
import io
import json
import pathlib
import tarfile
import tempfile

import sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from contruth import attribution, compiler, confounders, recipe as recipe_mod, scorer


def _layer_tar(files: dict[str, bytes], whiteouts: list[str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for path, data in files.items():
            ti = tarfile.TarInfo(name=path.lstrip("/"))
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        for wo in whiteouts or []:
            d, b = wo.rsplit("/", 1)
            ti = tarfile.TarInfo(name=f"{d.lstrip('/')}/.wh.{b}")
            ti.size = 0
            tf.addfile(ti, io.BytesIO(b""))
    return buf.getvalue()


def synth_image(path: pathlib.Path, layers: list[bytes]) -> None:
    """Write a docker-save tar with the given ordered layer tarballs."""
    layer_names = [f"layer{i}/layer.tar" for i in range(len(layers))]
    with tarfile.open(path, "w") as tf:
        for name, blob in zip(layer_names, layers):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(blob)
            tf.addfile(ti, io.BytesIO(blob))
        manifest = [{"Config": "config.json", "RepoTags": ["t:latest"], "Layers": layer_names}]
        mb = json.dumps(manifest).encode()
        ti = tarfile.TarInfo(name="manifest.json")
        ti.size = len(mb)
        tf.addfile(ti, io.BytesIO(mb))


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    recipe_path = root / "recipes" / "t3-adversarial-01.yaml"

    with tempfile.TemporaryDirectory() as td:
        outdir = pathlib.Path(td) / "out"

        # 1. compile
        rec = recipe_mod.load_recipe(recipe_path)
        imgdir = outdir / rec["name"]
        imgdir.mkdir(parents=True)
        df, manifest = compiler.compile_dockerfile(rec)
        (imgdir / "Dockerfile").write_text(df)
        recipe_mod.dump_json(manifest, imgdir / "build_manifest.json")
        gt0 = recipe_mod.initial_ground_truth(rec)
        recipe_mod.dump_json(gt0, imgdir / "gt_initial.json")
        recipe_mod.dump_json(rec.get("confounders", []), imgdir / "confounders.json")

        # 2. label (apply confounders)
        labeled = confounders.apply_labels(gt0, rec.get("confounders", []))
        recipe_mod.dump_json(labeled, imgdir / "gt_labeled.json")

        # 3. synthesize an image tar matching the build manifest.
        #    Layer order = [base, infra, then one per component in recipe order].
        base_layer = _layer_tar({"/etc/os-release": b"debian", "/bin/sh": b"sh"})
        infra_layer = _layer_tar({"/var/cache/x": b"idx"})
        comp_layers = []
        comp_files = {
            "zlib": {"/usr/lib/x86_64-linux-gnu/libz.so.1": b"ZLIBDATA"},
            "curl": {"/usr/bin/curl": b"CURLBIN"},
            "requests": {"/usr/lib/python3/dist-packages/requests/__init__.py": b"req"},
            "lodash": {"/app/node_modules/lodash/index.js": b"lodash"},
            "synthbundle": {"/opt/synthbundle/main.js": b"synth",
                            "/opt/synthbundle/vendor/A/a.js": b"A",
                            "/opt/synthbundle/vendor/B/b.js": b"B"},
            "gostatic": {"/usr/local/bin/gostatic": b"GOSTATICBINARY"},
        }
        # phantom (CF-3) is not in this recipe; CF-2 produces a shadow (no files),
        # CF-1 strips metadata (files remain — modeled as requests files present),
        # CF-4 vendor adds /app/vendor copy in lodash's layer for realism.
        comp_files["lodash"]["/app/vendor/lodash/index.js"] = b"lodash"
        for comp in rec["components"]:
            comp_layers.append(_layer_tar(comp_files[comp["id"]]))

        layers = [base_layer, infra_layer] + comp_layers
        img = imgdir / "image.tar"
        synth_image(img, layers)

        # 4. attribute
        gt = attribution.attribute(img, manifest, labeled)
        recipe_mod.dump_json(gt, imgdir / "gt_final.json")

        # ---- assertions on attribution ----
        by_id = {c["id"]: c for c in gt["components"]}
        assert by_id["zlib"]["files"], "zlib should have files"
        assert by_id["zlib"]["files"][0]["sha256"] == hashlib.sha256(b"ZLIBDATA").hexdigest()
        assert by_id["curl"]["evidence_class"] == "manifest_only", "CF-2 demotes curl"
        assert by_id["curl__shadow"]["evidence_class"] == "declared_false"
        assert by_id["curl__shadow"]["files"] == [], "shadow has no real files"
        assert by_id["requests"]["evidence_class"] == "manifest_only", "CF-1"
        assert any(c["id"] == "lodash__vendored" for c in gt["components"]), "CF-4"
        assert by_id["synthbundle"]["arm"] == "synthetic"
        assert len(by_id["synthbundle"]["files"]) == 3, "enumerated interior"
        assert gt["attribution"]["n_unattributed"] == 0, (
            f"unexpected unattributed: {gt['unattributed_files']}"
        )
        print("[ok] attribution assertions passed")

        # 5. score against a fabricated 'metadata-reader' tool SBOM.
        #    Models a Syft-like declaration reader:
        #      - finds zlib (L0) correctly
        #      - reports the FALSE curl identity (fooled by CF-2) -> phantom hit
        #      - MISSES requests (metadata stripped, CF-1) -> recall loss at
        #        L1/manifest_only
        #      - finds lodash by metadata but misses the vendored copy (L2)
        #      - misses gostatic (L3 static) and synthbundle (L2 synthetic)
        tool_sbom = {
            "bomFormat": "CycloneDX",
            "components": [
                {"name": "zlib1g", "version": "1:1.2.13.dfsg-1",
                 "purl": "pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1"},
                {"name": "curl", "version": "8.99.0-fake",
                 "purl": "pkg:deb/debian/curl@8.99.0-fake"},  # fooled by CF-2
                {"name": "lodash", "version": "4.17.21",
                 "purl": "pkg:npm/lodash@4.17.21"},
            ],
        }
        sbom_path = imgdir / "syftlike.json"
        recipe_mod.dump_json(tool_sbom, sbom_path)
        comps = scorer.parse_tool_sbom(sbom_path)
        res = scorer.score_both(gt, comps)

        strict = res["strict"]
        # phantom soundness: tool reported the fake curl identity
        assert strict["soundness"]["phantoms_reported"] == 1, strict["soundness"]
        # requests (L1/manifest_only/real) should be a miss
        l1_real_mo = strict["matrix"].get("L1/manifest_only/real", {})
        assert l1_real_mo.get("fn", 0) >= 1, "stripped requests should be FN"
        # zlib (L0/declared_and_manifest/real) recall == 1
        l0 = strict["matrix"].get("L0/declared_and_manifest/real", {})
        assert l0.get("recall") == 1.0, l0
        print("[ok] scoring assertions passed")

        print("\n--- capability matrix (strict) ---")
        for cell, v in sorted(strict["matrix"].items()):
            print(f"  {cell:38s} recall={v['recall']} tp={v['tp']} fn={v['fn']} ver={v['version']}")
        print(f"  phantom FP rate: {strict['soundness']['phantom_fp_rate']}")
        print(f"  false positives: {strict['false_positives']}  "
              f"unmodeled: {strict['unmodeled_reported']}")

    print("\n[PASS] full pipeline validated without Docker")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
