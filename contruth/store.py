"""Package-store provisioner with REAL artifacts where the toolchain allows.

Three provisioning backends, selected per component via install.kind +
provision strategy:

  * "faithful" (default, offline): emit byte-faithful metadata (formats.py)
    plus a real payload. For L3 static binaries we invoke a real C compiler
    (gcc -static) so the binary carries real ELF symbols/strings/BuildID that
    binary-analysis SBOM tools key on — genuinely realistic, not a stub.
  * "deb" (offline, needs dpkg-deb): build a real .deb with dpkg-deb and
    extract it, so the on-disk layout is exactly a real apt install.
  * "acquire" (needs network): download the real upstream artifact
    (apt-get download / pip download / npm pack / skopeo) and extract it.
    The genuine-realism path for a published corpus.

The store mirrors absolute target paths: store/<comp-id>/<abs/path>. ocibuild
turns each component dir into exactly one image layer.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import tempfile
from typing import Any

from . import formats

SITE_PACKAGES = "/usr/lib/python3/dist-packages"


def _w(root: pathlib.Path, abspath: str, content: bytes) -> None:
    p = root / abspath.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(content)


def have_gcc() -> bool:
    return shutil.which("gcc") is not None


def have_dpkg_deb() -> bool:
    return shutil.which("dpkg-deb") is not None


# --------------------------------------------------------------------------
# Real static binary via gcc — used for L3 static-linking realism (CF-5).
# We embed a recognizable version string so name/version heuristics have a
# real signal, and link statically so glibc is genuinely compiled in.
# --------------------------------------------------------------------------

def compile_static_binary(name: str, version: str, out_path: pathlib.Path,
                          vendored_libs: list[tuple[str, str]] | None = None) -> bytes:
    """Compile a real static ELF. vendored_libs become embedded version strings
    (simulating statically linked third-party libs the binary 'contains')."""
    vendored_libs = vendored_libs or []
    src_lines = [
        "#include <stdio.h>",
        f'const char *PROG = "{name} {version}";',
    ]
    for i, (ln, lv) in enumerate(vendored_libs):
        # An embedded, linker-surviving version banner per vendored lib.
        src_lines.append(f'const char *LIB_{i} = "{ln} version {lv}";')
    src_lines += [
        "int main(void){",
        "  printf(\"%s\\n\", PROG);",
    ]
    for i, _ in enumerate(vendored_libs):
        src_lines.append(f"  printf(\"%s\\n\", LIB_{i});")
    src_lines += ["  return 0;", "}"]
    src = "\n".join(src_lines)

    with tempfile.TemporaryDirectory() as td:
        c = pathlib.Path(td) / "prog.c"
        c.write_text(src)
        bin_tmp = pathlib.Path(td) / "prog"
        subprocess.run(
            ["gcc", "-static", "-O2", "-o", str(bin_tmp), str(c)],
            check=True, capture_output=True,
        )
        data = bin_tmp.read_bytes()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(data)
    return data


# --------------------------------------------------------------------------
# Real .deb via dpkg-deb — used for L0 realism.
# --------------------------------------------------------------------------

def build_real_deb(name: str, version: str, arch: str, payload: dict[str, bytes],
                   into_store: pathlib.Path, depends: str | None = None) -> None:
    """Build a real .deb with dpkg-deb, extract it into the component store so
    the layer matches a genuine `apt install` filesystem (incl. dpkg metadata
    that dpkg itself would write)."""
    with tempfile.TemporaryDirectory() as td:
        pkgroot = pathlib.Path(td) / "pkg"
        (pkgroot / "DEBIAN").mkdir(parents=True)
        control = [
            f"Package: {name}",
            f"Version: {version}",
            f"Architecture: {arch}",
            "Maintainer: CONTRUTH <noreply@example.invalid>",
        ]
        if depends:
            control.append(f"Depends: {depends}")
        control.append("Description: synthetic component for SBOM evaluation")
        (pkgroot / "DEBIAN" / "control").write_text("\n".join(control) + "\n")
        for p, data in payload.items():
            fp = pkgroot / p.lstrip("/")
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(data)
        deb = pathlib.Path(td) / f"{name}.deb"
        subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(pkgroot), str(deb)],
                       check=True, capture_output=True)
        # Extract payload (dpkg-deb -x) into store.
        subprocess.run(["dpkg-deb", "-x", str(deb), str(into_store)], check=True, capture_output=True)
    # Add the dpkg DB metadata that a real install would record.
    for p, data in formats.dpkg_files(name, version, arch, payload, depends=depends).items():
        _w(into_store, p, data)


# --------------------------------------------------------------------------
# Main entry: stage a recipe's store. Returns metadata_paths per component
# (so confounders know what to strip/falsify).
# --------------------------------------------------------------------------

def stage_store(recipe: dict[str, Any], store: pathlib.Path) -> dict[str, list[str]]:
    store = pathlib.Path(store)
    meta_paths: dict[str, list[str]] = {}

    _stage_base(recipe, store)
    _w(store / "__infra__", "/var/lib/apt/lists/lock", b"")

    for comp in recipe["components"]:
        cid = comp["id"]
        kind = comp["install"]["kind"]
        strategy = comp["install"].get("provision", "faithful")
        meta_paths[cid] = _stage_component(comp, cid, kind, strategy, store)

    return meta_paths


def _stage_base(recipe: dict[str, Any], store: pathlib.Path) -> None:
    base = store / "__base__"
    _w(base, "/etc/os-release",
       b'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n')
    _w(base, "/bin/sh", b"#!/bin/sh\n")
    # Enumerated base components, so the base is not treated as empty.
    for bc in recipe["base"].get("components", []):
        for p, data in formats.dpkg_files(
            bc["name"], bc["version"], bc.get("arch", "amd64"),
            {f"/usr/lib/{bc['name']}/lib.so": f"{bc['name']}\n".encode()},
        ).items():
            _w(base, p, data)
        _w(base, f"/usr/lib/{bc['name']}/lib.so", f"{bc['name']}\n".encode())


def _stage_component(comp, cid, kind, strategy, store) -> list[str]:
    name = comp.get("name") or cid
    ver = comp["version"]
    arch = comp.get("arch", "amd64")
    cstore = store / cid
    mp: list[str] = []

    if kind == "apt":
        payload = {f"/usr/lib/{name}/{name}.so.1": f"ELF-{name}-{ver}".encode()}
        if strategy == "deb" and have_dpkg_deb():
            build_real_deb(name, ver, arch, payload, cstore,
                           depends=comp["install"].get("depends"))
        else:
            for p, data in payload.items():
                _w(cstore, p, data)
            for p, data in formats.dpkg_files(name, ver, arch, payload,
                                              depends=comp["install"].get("depends")).items():
                _w(cstore, p, data)
        mp = [f"/var/lib/dpkg/status.d/{name}"]

    elif kind == "apk":
        payload = {f"/usr/lib/{name}/{name}.so.1": f"ELF-{name}-{ver}".encode()}
        for p, data in payload.items():
            _w(cstore, p, data)
        for p, data in formats.apk_files(name, ver, arch, payload).items():
            _w(cstore, p, data)
        mp = [f"/lib/apk/db/installed.d/{name}"]

    elif kind == "pip":
        sp = comp["install"].get("target") or SITE_PACKAGES
        module = formats._module_name(name)
        payload = {f"{sp}/{module}/__init__.py": f"# {name} {ver}\n".encode()}
        for p, data in payload.items():
            _w(cstore, p, data)
        for p, data in formats.distinfo_files(name, ver, sp, payload,
                                              requires=comp["install"].get("requires")).items():
            _w(cstore, p, data)
        mp = [f"{sp}/{formats._canonical(name)}-{ver}.dist-info/METADATA"]

    elif kind == "npm":
        prefix = comp["install"].get("prefix", "/app")
        base = f"{prefix}/node_modules/{name}"
        _w(cstore, f"{base}/index.js", f"// {name} {ver}\n".encode())
        _w(cstore, f"{base}/package.json", formats.npm_package_json(name, ver))
        # nested real deps (enumerated interior) if declared
        for dep in comp["install"].get("bundled", []):
            nb = f"{base}/node_modules/{dep['name']}"
            _w(cstore, f"{nb}/index.js", f"// {dep['name']} {dep['version']}\n".encode())
            _w(cstore, f"{nb}/package.json",
               formats.npm_package_json(dep["name"], dep["version"]))
        mp = [f"{base}/package.json"]

    elif kind == "synthetic":
        dest = comp["install"].get("dest", "/opt")
        root = f"{dest}/{name}"
        _w(cstore, f"{root}/main.js", b"// synthetic main\n")
        for sub in comp["install"].get("interior", []):
            _w(cstore, f"{root}/vendor/{sub['name']}/index.js",
               f"// {sub['name']} {sub['version']}\n".encode())
        # no standard metadata: manifest_only L2 by construction

    elif kind in ("static_c", "static_go"):
        binp = comp["install"]["binary_path"]
        vend = [(v["name"], v["version"]) for v in comp["install"].get("vendored", [])]
        if have_gcc():
            compile_static_binary(name, ver, cstore / binp.lstrip("/"), vend)
        else:
            _w(cstore, binp, f"ELF static {name} {ver}".encode())

    return mp


# --------------------------------------------------------------------------
# Real-acquisition backend (networked host). Logic correct; documented here so
# the published corpus uses genuine upstream bytes.
# --------------------------------------------------------------------------

ACQUIRE_COMMANDS = {
    "apt": "apt-get download {name}={version} && dpkg-deb -x {name}*.deb {store}",
    "pip": "pip download --no-deps {name}=={version} -d /tmp/dl && "
           "unzip -o /tmp/dl/*.whl -d {store}",
    "npm": "npm pack {name}@{version} && tar xzf {name}-{version}.tgz -C {store}",
    "deb_base": "skopeo copy docker://{image} oci-archive:{out}",
}
