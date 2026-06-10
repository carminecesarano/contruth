"""Test the real `docker build` path (step 4) without Docker.

Two halves:
  1. Context generation: assert the generated Dockerfile is well-formed, has a
     builder stage, captures truth BEFORE confounders, and ships the build
     context files (synthetic tarball, C source, manifests).
  2. Ingest: synthesize an image tar containing realistic /contruth/gt/ capture
     records (apt diff TSV, pip --report JSON, npm ls JSON, manifests) PLUS a
     transitive dep apt pulled that the recipe never named, then assert ingest
     recovers the real transitive structure and applies confounder labels.

Run: python tests/test_realbuild.py
"""

from __future__ import annotations

import io
import json
import pathlib
import sys
import tarfile
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from contruth import dockergen, realtruth, recipe as recipe_mod


def _layer(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for p, d in files.items():
            ti = tarfile.TarInfo(name=p.lstrip("/"))
            ti.size = len(d)
            tf.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def _docker_save(path: pathlib.Path, layers: list[bytes]) -> None:
    names = [f"layer{i}/layer.tar" for i in range(len(layers))]
    with tarfile.open(path, "w") as tf:
        for n, b in zip(names, layers):
            ti = tarfile.TarInfo(name=n); ti.size = len(b)
            tf.addfile(ti, io.BytesIO(b))
        mf = json.dumps([{"Config": "c.json", "RepoTags": ["t:latest"], "Layers": names}]).encode()
        ti = tarfile.TarInfo(name="manifest.json"); ti.size = len(mf)
        tf.addfile(ti, io.BytesIO(mf))


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    rec = recipe_mod.load_recipe(root / "recipes" / "t3-adversarial-01.yaml")

    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)

        # --- 1. context generation ---
        ctx = tdp / "ctx"
        dockergen.generate_context(rec, ctx)
        df = (ctx / "Dockerfile").read_text()
        assert "FROM gcc:13 AS builder_gostatic" in df, "static builder stage missing"
        assert "pip install" in df and "--report" in df, "pip capture missing"
        assert "npm ls --all --json" in df, "npm capture missing"
        assert "comm -13" in df, "apt diff capture missing"
        # capture must come before confounders
        assert df.index("/contruth/gt/zlib.apt.tsv") < df.index("confounders applied")
        # falsify must target the specific package stanza, not a blind sed
        assert "awk -v p=" in df, "falsify should target a specific stanza"
        assert (ctx / "artifacts" / "synthbundle.tgz").exists()
        assert (ctx / "builders" / "gostatic" / "main.c").exists()
        assert (ctx / "recipe.json").exists()
        print("[ok] generated Dockerfile is well-formed (builder + capture-before-tamper)")

        # --- 2. ingest with a realistic capture fixture ---
        # apt captured zlib1g AND a transitive dep (libc6) the recipe never named
        zlib_apt = b"zlib1g\t1.2.13.dfsg-1\tamd64\nlibc6\t2.36-9+deb12u7\tamd64\n"
        zlib_files = b"zlib1g\t/usr/lib/x86_64-linux-gnu/libz.so.1\nlibc6\t/lib/x86_64-linux-gnu/libc.so.6\n"
        curl_apt = b"curl\t7.88.1-10+deb12u5\tamd64\n"
        curl_files = b"curl\t/usr/bin/curl\n"
        # pip --report: requests + its real transitive deps (urllib3, certifi...)
        pip_report = json.dumps({"install": [
            {"metadata": {"name": "requests", "version": "2.31.0"}},
            {"metadata": {"name": "urllib3", "version": "2.0.7"}},
            {"metadata": {"name": "certifi", "version": "2023.7.22"}},
        ]}).encode()
        npm_tree = json.dumps({"dependencies": {
            "lodash": {"version": "4.17.21"}}}).encode()
        synth_manifest = (ctx / "gt" / "synthbundle.manifest.json").read_bytes()
        go_manifest = (ctx / "gt" / "gostatic.manifest.json").read_bytes()

        gt_layer = _layer({
            "/contruth/gt/zlib.apt.tsv": zlib_apt,
            "/contruth/gt/zlib.files.tsv": zlib_files,
            "/contruth/gt/curl.apt.tsv": curl_apt,
            "/contruth/gt/curl.files.tsv": curl_files,
            "/contruth/gt/requests.pip.json": pip_report,
            "/contruth/gt/lodash.npm.json": npm_tree,
            "/contruth/gt/synthbundle.manifest.json": synth_manifest,
            "/contruth/gt/gostatic.manifest.json": go_manifest,
        })
        img = tdp / "image.tar"
        _docker_save(img, [_layer({"/etc/os-release": b"debian"}), gt_layer])

        gt = realtruth.ingest(img, rec)
        names = {c["name"] for c in gt["components"]}
        # REAL transitive resolution captured (not in the recipe!)
        assert "libc6" in names, "apt transitive dep should be captured"
        assert "urllib3" in names and "certifi" in names, "pip transitive deps should be captured"
        assert "minilib-a" in names, "enumerated synthetic interior present"
        assert "libcompress" in names, "static vendored lib present"
        print(f"[ok] ingest captured {len(gt['components'])} components incl. real transitive deps")

        # confounder labels applied
        curl_real = next(c for c in gt["components"]
                         if c["name"] == "curl" and "fake" not in c["version"])
        curl_shadow = next(c for c in gt["components"]
                           if c["name"] == "curl" and "fake" in c["version"])
        req = next(c for c in gt["components"] if c["name"] == "requests")
        assert req["evidence_class"] == "manifest_only", "CF-1 strip"
        assert curl_real["evidence_class"] == "manifest_only", "CF-2 falsify real"
        assert curl_shadow["evidence_class"] == "declared_false", "CF-2 shadow"
        assert any(c["confounders"] == ["vendor"] for c in gt["components"]), "CF-4 vendor"
        assert any(c["confounders"] == ["leftover"] for c in gt["components"]), "CF-6 leftover"
        print("[ok] confounder labels applied to captured ground truth")

        # --- file-level attribution + nested-npm L2 promotion ---
        npm_tree2 = json.dumps({"dependencies": {
            "express": {"version": "4.18.2", "dependencies": {
                "foo": {"version": "1.0.0"}}}}}).encode()
        record = (b"requests/__init__.py,sha256=abc,12\n"
                  b"requests/api.py,sha256=def,34\n")
        pip_report2 = json.dumps({"install": [
            {"metadata": {"name": "requests", "version": "2.31.0"}}]}).encode()
        fa_layer = _layer({
            "/contruth/gt/app.npm.json": npm_tree2,
            "/contruth/gt/req.pip.json": pip_report2,
            "/app/node_modules/express/index.js": b"// express\n",
            "/app/node_modules/express/node_modules/foo/index.js": b"// foo\n",
            "/usr/lib/python3/dist-packages/requests/__init__.py": b"# r\n",
            "/usr/lib/python3/dist-packages/requests/api.py": b"# api\n",
            "/usr/lib/python3/dist-packages/requests-2.31.0.dist-info/RECORD": record,
        })
        fa_img = tdp / "fa.tar"
        _docker_save(fa_img, [_layer({"/etc/os-release": b"debian"}), fa_layer])
        fgt = realtruth.ingest(fa_img, {"name": "fa", "base": {"image": "debian:bookworm-slim"},
                                        "components": [], "confounders": []})
        fby = {c["name"]: c for c in fgt["components"]}
        assert fby["express"]["layer_class"] == "L1", "top-level npm dep is L1"
        assert fby["foo"]["layer_class"] == "L2", "nested npm dep promoted to L2"
        assert len(fby["express"]["files"]) == 1 and fby["express"]["files"][0]["sha256"], "npm file hash"
        assert len(fby["requests"]["files"]) == 2, "pip files from RECORD"
        assert all(f["sha256"] for f in fby["requests"]["files"]), "pip file hashes"
        print("[ok] npm/pip file hashes attached; nested npm deps tagged L2")

    print("\n[PASS] real docker-build path validated (generation + ingest) without Docker")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
