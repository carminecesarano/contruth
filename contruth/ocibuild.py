"""Pure-Python image collector/builder — no Docker daemon required.

The v0.1 pipeline could only *synthesize* a fixture or shell out to `docker
build` on an external host. This module actually **collects/assembles** images
locally: it materializes each component's files as its own layer tarball and
writes a `docker save`-compatible image tar that attribution.py reads directly.

This keeps the single-source principle: the same recipe that names components
also drives which files land in which layer, so the layer diff is exact
manifest truth — and now it is produced here, end to end, with real bytes.

A component's files come from a *package store*: a directory tree of payloads
keyed by component id (store/<id>/<files...>). For the construction arm this is
where you stage real package contents (extracted .deb/.whl/npm tarballs) or
authored synthetic-arm bytes. No network or Docker needed to build.
"""

from __future__ import annotations

import hashlib
import io
import json
import pathlib
import tarfile
import time
from typing import Any

WHITEOUT_PREFIX = ".wh."


def _add_tree_to_tar(tf: tarfile.TarFile, src_root: pathlib.Path, arcprefix: str = "") -> dict[str, str]:
    """Add every file under src_root to the tar at its recorded path.

    The store layout encodes absolute target paths by mirroring them under
    src_root: store/<id>/usr/lib/libz.so.1 -> /usr/lib/libz.so.1 in the image.
    Returns {abs_path: sha256}.
    """
    hashes: dict[str, str] = {}
    for p in sorted(src_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(src_root).as_posix()
        target = "/" + rel
        data = p.read_bytes()
        ti = tarfile.TarInfo(name=target.lstrip("/"))
        ti.size = len(data)
        ti.mtime = 0  # deterministic
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(data))
        hashes[target] = hashlib.sha256(data).hexdigest()
    return hashes


def _layer_blob(src_root: pathlib.Path, whiteouts: list[str] | None = None) -> tuple[bytes, dict[str, str], list[str]]:
    """Build one layer tarball from a store subtree (+ optional deletions)."""
    buf = io.BytesIO()
    removed: list[str] = []
    with tarfile.open(fileobj=buf, mode="w") as tf:
        hashes = _add_tree_to_tar(tf, src_root) if src_root.exists() else {}
        for wo in whiteouts or []:
            d, b = wo.rsplit("/", 1)
            ti = tarfile.TarInfo(name=f"{d.lstrip('/')}/{WHITEOUT_PREFIX}{b}")
            ti.size = 0
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(b""))
            removed.append(wo)
    return buf.getvalue(), hashes, removed


def build_image(
    recipe: dict[str, Any],
    build_manifest: list[dict],
    store: pathlib.Path,
    out_tar: pathlib.Path,
) -> dict[str, Any]:
    """Assemble a docker-save image tar from the package store.

    Layer order mirrors build_manifest: [__base__, (__infra__?), component...].
    Returns a build report (layer digests + per-layer file counts) for auditing.

    The base layer is materialized from store/__base__ if present (the enumerated
    minimal base), else an empty layer. Confounder file-level effects that *remove*
    files (phantom CF-3) or relocate them are expressed via per-component
    `whiteouts`/store contents staged by the caller (see collect_construction()).
    """
    store = pathlib.Path(store)
    layer_blobs: list[bytes] = []
    report_layers: list[dict] = []

    # Map component id -> recipe component (for confounder file effects).
    comp_by_id = {c["id"]: c for c in recipe["components"]}

    for row in build_manifest:
        role = row["layer_role"]
        if role == "__base__":
            sub = store / "__base__"
            blob, hashes, _ = _layer_blob(sub)
            layer_blobs.append(blob)
            report_layers.append({"role": "__base__", "files": len(hashes)})
        elif role == "__infra__":
            sub = store / "__infra__"
            blob, hashes, _ = _layer_blob(sub)
            layer_blobs.append(blob)
            report_layers.append({"role": "__infra__", "files": len(hashes)})
        else:
            cid = row["component_id"]
            sub = store / cid
            whiteouts = comp_by_id.get(cid, {}).get("_whiteouts", [])
            blob, hashes, removed = _layer_blob(sub, whiteouts)
            layer_blobs.append(blob)
            report_layers.append(
                {"role": "component", "id": cid, "files": len(hashes), "removed": removed}
            )

    _write_docker_save(out_tar, layer_blobs, recipe["name"])
    return {
        "image": recipe["name"],
        "out_tar": str(out_tar),
        "n_layers": len(layer_blobs),
        "layers": report_layers,
    }


def _write_docker_save(path: pathlib.Path, layer_blobs: list[bytes], name: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    layer_names = [f"layer{i}/layer.tar" for i in range(len(layer_blobs))]
    diff_ids = ["sha256:" + hashlib.sha256(b).hexdigest() for b in layer_blobs]
    config = {
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
        "history": [{"created": "1970-01-01T00:00:00Z"} for _ in layer_blobs],
    }
    config_bytes = json.dumps(config).encode()
    config_name = "config.json"
    with tarfile.open(path, "w") as tf:
        for lname, blob in zip(layer_names, layer_blobs):
            ti = tarfile.TarInfo(name=lname)
            ti.size = len(blob)
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(blob))
        ci = tarfile.TarInfo(name=config_name)
        ci.size = len(config_bytes)
        tf.addfile(ci, io.BytesIO(config_bytes))
        manifest = [
            {
                "Config": config_name,
                "RepoTags": [f"contruth/{name}:latest"],
                "Layers": layer_names,
            }
        ]
        mb = json.dumps(manifest).encode()
        mi = tarfile.TarInfo(name="manifest.json")
        mi.size = len(mb)
        tf.addfile(mi, io.BytesIO(mb))


# --------------------------------------------------------------------------
# Confounder FILE effects (on-disk half of confounders.py's label half).
# Full catalog CF-1..CF-10. Each mutates the package store before build_image
# so the assembled image physically embodies the tampering, in lockstep with
# the labels emitted by confounders.apply_labels.
# --------------------------------------------------------------------------

from . import store as store_mod  # noqa: E402
from . import formats  # noqa: E402


def stage_confounder_files(recipe: dict[str, Any], store: pathlib.Path) -> None:
    store = pathlib.Path(store)
    comp_by_id = {c["id"]: c for c in recipe["components"]}

    for conf in recipe.get("confounders", []):
        ctype = conf["type"]
        target_id = conf.get("target")
        cstore = store / target_id if target_id else None

        if ctype == "strip_metadata":  # CF-1
            for meta in conf.get("metadata_paths", []):
                _delete_from_store(cstore, meta)

        elif ctype == "falsify_metadata":  # CF-2
            # Rewrite metadata to a *valid* stanza declaring a fake identity, so
            # a real parser is genuinely fooled (not just handed garbage).
            fake_name = conf.get("fake_name", comp_by_id[target_id].get("name", target_id))
            fake_ver = conf.get("fake_version", "0.0.0")
            for meta in conf.get("metadata_paths", []):
                blob = _falsified_metadata(meta, fake_name, fake_ver)
                _overwrite_in_store(cstore, meta, blob)

        elif ctype == "phantom":  # CF-3
            comp = comp_by_id[target_id]
            comp.setdefault("_whiteouts", []).extend(conf.get("file_paths", []))
            # Also delete the real payload from the store so only metadata ships.
            for fp in conf.get("file_paths", []):
                _delete_from_store(cstore, fp)

        elif ctype == "vendor":  # CF-4
            _copy_tree(cstore, store / f"{target_id}__vendored",
                       dest_prefix=conf.get("dest", "/app/vendor"))

        elif ctype == "bundled_so":  # CF-9
            # Place a real shared object inside the target's payload dir.
            so_name = conf.get("so_name", "libbundled")
            so_ver = conf.get("so_version", "1.0.0")
            dest = conf.get("dest", f"/usr/lib/{comp_by_id[target_id].get('name', target_id)}")
            if store_mod.have_gcc():
                _compile_shared_object(so_name, so_ver, cstore / dest.lstrip("/") / f"{so_name}.so.1")
            else:
                _overwrite_in_store(cstore, f"{dest}/{so_name}.so.1",
                                    f"ELF {so_name} {so_ver}".encode())

        elif ctype == "duplicate_version":  # CF-7
            # Stage a second version of the same package as its own component dir.
            base = comp_by_id[target_id]
            _stage_duplicate(base, conf["second_version"], store / f"{target_id}__dupe")

        elif ctype == "relocation":  # CF-10
            # Move the component's tree under a new prefix (simulates relocated
            # install). The metadata still references original paths -> mismatch.
            _relocate_tree(cstore, conf.get("from_prefix", "/usr/lib"),
                           conf.get("dest", "/opt/relocated"))

        elif ctype == "nonstandard_prefix":  # CF-8
            # handled at recipe authoring time (install.target/prefix); nothing
            # to mutate post-stage. Present for completeness.
            pass

        elif ctype == "leftover":  # CF-6
            # Leftover is staged as its own component dir by the corpus builder
            # (store/<leftover-id>); nothing to mutate here.
            pass


def _falsified_metadata(meta_path: str, fake_name: str, fake_ver: str) -> bytes:
    if "dpkg" in meta_path:
        return next(iter(formats.dpkg_files(
            fake_name, fake_ver, "amd64", {"/x": b"x"}).values()))
    if "apk" in meta_path:
        return next(iter(formats.apk_files(fake_name, fake_ver, "amd64", {"/x": b"x"}).values()))
    if "METADATA" in meta_path:
        return (f"Metadata-Version: 2.1\nName: {fake_name}\nVersion: {fake_ver}\n").encode()
    if "package.json" in meta_path:
        return formats.npm_package_json(fake_name, fake_ver)
    return f"Name: {fake_name}\nVersion: {fake_ver}\n".encode()


def _compile_shared_object(name: str, version: str, out_path: pathlib.Path) -> None:
    import subprocess, tempfile
    src = f'const char *V="{name} {version}";\nint sym_{name.replace("-","_")}(void){{return 0;}}\n'
    with tempfile.TemporaryDirectory() as td:
        c = pathlib.Path(td) / "l.c"
        c.write_text(src)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-o", str(out_path), str(c)],
                       check=True, capture_output=True)


def _stage_duplicate(base_comp: dict, second_version: str, dst: pathlib.Path) -> None:
    name = base_comp.get("name", base_comp["id"])
    kind = base_comp["install"]["kind"]
    if kind == "npm":
        prefix = base_comp["install"].get("prefix", "/app")
        # second copy under a nested node_modules (npm's real dedup-failure layout)
        b = f"{prefix}/node_modules/somepkg/node_modules/{name}"
        _overwrite_in_store(dst, f"{b}/index.js", f"// {name} {second_version}\n".encode())
        _overwrite_in_store(dst, f"{b}/package.json",
                            formats.npm_package_json(name, second_version))
    else:
        sp = "/usr/lib/python3/dist-packages"
        module = formats._module_name(name)
        _overwrite_in_store(dst, f"{sp}/{module}/__init__.py",
                            f"# {name} {second_version}\n".encode())
        for p, data in formats.distinfo_files(
                name, second_version, sp,
                {f"{sp}/{module}/__init__.py": b"x"}).items():
            _overwrite_in_store(dst, p, data)


def _relocate_tree(comp_store: pathlib.Path, from_prefix: str, dest: str) -> None:
    if not comp_store.exists():
        return
    src = comp_store / from_prefix.lstrip("/")
    if not src.exists():
        return
    for p in list(src.rglob("*")):
        if p.is_file():
            rel = p.relative_to(comp_store)
            new = comp_store / dest.lstrip("/") / rel.relative_to(from_prefix.lstrip("/"))
            new.parent.mkdir(parents=True, exist_ok=True)
            new.write_bytes(p.read_bytes())
            p.unlink()


def _delete_from_store(comp_store: pathlib.Path, abspath: str) -> None:
    if comp_store is None:
        return
    p = comp_store / abspath.lstrip("/")
    if p.exists():
        p.unlink()


def _overwrite_in_store(comp_store: pathlib.Path, abspath: str, blob: bytes) -> None:
    p = comp_store / abspath.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(blob)


def _copy_tree(src_comp_store: pathlib.Path, dst_comp_store: pathlib.Path, dest_prefix: str) -> None:
    if not src_comp_store.exists():
        return
    for p in src_comp_store.rglob("*"):
        if p.is_file():
            rel = p.relative_to(src_comp_store)
            target = dst_comp_store / dest_prefix.lstrip("/") / rel.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(p.read_bytes())
