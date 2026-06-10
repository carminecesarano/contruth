"""Reference cataloger: a metadata-reading SBOM generator over the real formats.

This stands in for Syft/Trivy in the offline sandbox. It is a *declaration
reader*: it parses dpkg/apk/dist-info/npm metadata exactly as the real tools'
catalogers do, with NO knowledge of CONTRUTH ground truth. We use it for two
things:

  1. Realism check: if this parser (written only against the public formats)
     recovers the declared components from a built image, the synthetic
     metadata is format-faithful enough that real tools would too.
  2. A baseline "metadata-reader" tool in the corpus, so the capability matrix
     has at least one real declaration-reader even without network access to
     install Syft.

It deliberately does NOT do binary analysis or filesystem-manifest inference,
so on adversarial images it should be fooled exactly like a real metadata
reader (missing stripped packages, reporting falsified identities) — which is
the behavior the corpus is designed to expose.

Output: CycloneDX-style component list (scorer.ToolComponent compatible JSON).
"""

from __future__ import annotations

import json
import pathlib
import re
import tarfile
from typing import Any

from . import attribution


def catalog_image(image_tar: pathlib.Path) -> list[dict]:
    """Reconstruct the effective filesystem, then run catalogers over it."""
    fs = _effective_fs(image_tar)
    comps: list[dict] = []
    comps += _dpkg_catalog(fs)
    comps += _apk_catalog(fs)
    comps += _python_catalog(fs)
    comps += _npm_catalog(fs)
    return comps


def _effective_fs(image_tar: pathlib.Path) -> dict[str, bytes]:
    """Materialize the union filesystem (later layers win; honor whiteouts),
    returning {path: bytes} for files we need to parse."""
    layer_paths = attribution.read_layer_order(pathlib.Path(image_tar))
    fs: dict[str, bytes] = {}
    with tarfile.open(image_tar, "r") as tf:
        for lp in layer_paths:
            inner = tf.extractfile(tf.getmember(lp))
            with tarfile.open(fileobj=inner, mode="r") as lf:
                for m in lf.getmembers():
                    name = "/" + m.name.lstrip("./")
                    base = name.rsplit("/", 1)[-1]
                    if base == ".wh..wh..opq":
                        prefix = name.rsplit("/", 1)[0] + "/"
                        for k in list(fs):
                            if k.startswith(prefix):
                                del fs[k]
                        continue
                    if base.startswith(".wh."):
                        original = name.replace(".wh.", "", 1)
                        fs.pop(original, None)
                        continue
                    if m.isfile():
                        f = lf.extractfile(m)
                        if f:
                            fs[name] = f.read()
    return fs


# ---- dpkg cataloger ------------------------------------------------------

def _dpkg_catalog(fs: dict[str, bytes]) -> list[dict]:
    out = []
    # status.d fragments and a monolithic status file are both supported.
    candidates = [p for p in fs if p.startswith("/var/lib/dpkg/status.d/")]
    if "/var/lib/dpkg/status" in fs:
        candidates.append("/var/lib/dpkg/status")
    for p in candidates:
        text = fs[p].decode("utf-8", "replace")
        for stanza in re.split(r"\n\s*\n", text):
            fields = _parse_rfc822(stanza)
            if "Package" in fields and "Version" in fields:
                out.append({
                    "name": fields["Package"].strip(),
                    "version": fields["Version"].strip(),
                    "purl": f"pkg:deb/debian/{fields['Package'].strip()}@{fields['Version'].strip()}",
                })
    return out


# ---- apk cataloger -------------------------------------------------------

def _apk_catalog(fs: dict[str, bytes]) -> list[dict]:
    out = []
    candidates = [p for p in fs if p.startswith("/lib/apk/db/installed")]
    for p in candidates:
        text = fs[p].decode("utf-8", "replace")
        for stanza in re.split(r"\n\s*\n", text):
            name = ver = None
            for line in stanza.splitlines():
                if line.startswith("P:"):
                    name = line[2:].strip()
                elif line.startswith("V:"):
                    ver = line[2:].strip()
            if name and ver:
                out.append({
                    "name": name, "version": ver,
                    "purl": f"pkg:apk/alpine/{name}@{ver}",
                })
    return out


# ---- python (dist-info) cataloger ---------------------------------------

def _python_catalog(fs: dict[str, bytes]) -> list[dict]:
    out = []
    for p in fs:
        if p.endswith(".dist-info/METADATA"):
            fields = _parse_rfc822(fs[p].decode("utf-8", "replace"))
            name = fields.get("Name", "").strip()
            ver = fields.get("Version", "").strip()
            if name and ver:
                out.append({
                    "name": name, "version": ver,
                    "purl": f"pkg:pypi/{name.lower().replace('_','-')}@{ver}",
                })
    return out


# ---- npm cataloger -------------------------------------------------------

def _npm_catalog(fs: dict[str, bytes]) -> list[dict]:
    out = []
    for p in fs:
        if p.endswith("/package.json") and "/node_modules/" in p:
            try:
                obj = json.loads(fs[p])
            except Exception:
                continue
            name, ver = obj.get("name"), obj.get("version")
            if name and ver:
                out.append({
                    "name": name, "version": ver,
                    "purl": f"pkg:npm/{name}@{ver}",
                })
    return out


def _parse_rfc822(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line[0] in " \t" and key:  # continuation
            fields[key] += "\n" + line.strip()
        elif ":" in line:
            key, val = line.split(":", 1)
            key = key.strip()
            fields[key] = val.strip()
    return fields


def write_cyclonedx(components: list[dict], out_path: pathlib.Path) -> None:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components}
    out_path.write_text(json.dumps(doc, indent=2) + "\n")
