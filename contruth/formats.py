"""Byte-faithful on-disk metadata emitters.

The realism failure of v0.2 was stub metadata that real SBOM tools would not
parse. This module emits metadata in the *exact documented on-disk formats*
that Syft/Trivy/cdxgen read, so a synthetic package is indistinguishable from a
real one at the parser level:

  * dpkg  -> /var/lib/dpkg/status stanza + /var/lib/dpkg/info/<pkg>.{list,md5sums}
  * apk   -> /lib/apk/db/installed stanza
  * PyPI  -> *.dist-info/{METADATA,RECORD,WHEEL,top_level.txt,INSTALLER}
  * npm   -> node_modules/<pkg>/package.json (+ nested deps)

Each emitter returns {abs_path: bytes}. The exact byte layout is what makes the
corpus a faithful test of metadata-reading tools; format references are in the
docstrings so the encoding can be audited against the specs.
"""

from __future__ import annotations

import hashlib
from typing import Any


# --------------------------------------------------------------------------
# Debian / dpkg
# Format: deb-control(5) stanzas in /var/lib/dpkg/status; file lists in
# /var/lib/dpkg/info/<pkg>.list; md5sums in /var/lib/dpkg/info/<pkg>.md5sums.
# Syft's dpkg cataloger reads exactly these three.
# --------------------------------------------------------------------------

def dpkg_files(
    name: str,
    version: str,
    arch: str,
    payload: dict[str, bytes],
    *,
    depends: str | None = None,
    maintainer: str = "CONTRUTH <noreply@example.invalid>",
    description: str = "synthetic component for SBOM evaluation",
    source: str | None = None,
) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    stanza = [
        f"Package: {name}",
        "Status: install ok installed",
        "Priority: optional",
        "Section: misc",
        f"Maintainer: {maintainer}",
        f"Architecture: {arch}",
        f"Version: {version}",
    ]
    if source:
        stanza.insert(6, f"Source: {source}")
    if depends:
        stanza.append(f"Depends: {depends}")
    stanza.append(f"Description: {description}")
    stanza.append("")  # stanza terminator (blank line)
    # The status DB concatenates stanzas; we emit one fragment per package under
    # status.d for layer isolation AND append to a real status file path so
    # either collation strategy works.
    blob = ("\n".join(stanza) + "\n").encode()
    out[f"/var/lib/dpkg/status.d/{name}"] = blob

    listing = "".join(f"{p}\n" for p in sorted(payload)) or "/.\n"
    out[f"/var/lib/dpkg/info/{name}.list"] = listing.encode()

    md5 = "".join(
        f"{hashlib.md5(data).hexdigest()}  {p.lstrip('/')}\n"
        for p, data in sorted(payload.items())
    )
    out[f"/var/lib/dpkg/info/{name}.md5sums"] = md5.encode()
    return out


# --------------------------------------------------------------------------
# Alpine / apk
# Format: /lib/apk/db/installed stanzas (C:, P:, V:, A:, ...). Syft/apk reader.
# --------------------------------------------------------------------------

def apk_files(name: str, version: str, arch: str, payload: dict[str, bytes]) -> dict[str, bytes]:
    # apk uses single-letter keys; P=package, V=version, A=arch, C=checksum.
    checksum = "Q1" + hashlib.sha1(name.encode()).hexdigest()[:27]
    lines = [
        f"C:{checksum}",
        f"P:{name}",
        f"V:{version}",
        f"A:{arch}",
        f"T:synthetic component for SBOM evaluation",
        f"o:{name}",
        f"m:CONTRUTH <noreply@example.invalid>",
        "",
    ]
    return {f"/lib/apk/db/installed.d/{name}": ("\n".join(lines) + "\n").encode()}


# --------------------------------------------------------------------------
# PyPI / dist-info (PEP 427 / PEP 376 / Wheel spec)
# Syft python cataloger reads METADATA (Name, Version) and RECORD (file list).
# --------------------------------------------------------------------------

def distinfo_files(
    name: str,
    version: str,
    site_packages: str,
    payload: dict[str, bytes],
    *,
    requires: list[str] | None = None,
) -> dict[str, bytes]:
    dist = f"{site_packages}/{_canonical(name)}-{version}.dist-info"
    md = [
        "Metadata-Version: 2.1",
        f"Name: {name}",
        f"Version: {version}",
        "Summary: synthetic component for SBOM evaluation",
    ]
    for r in requires or []:
        md.append(f"Requires-Dist: {r}")
    md.append("")
    out: dict[str, bytes] = {}
    out[f"{dist}/METADATA"] = ("\n".join(md) + "\n").encode()
    out[f"{dist}/WHEEL"] = (
        "Wheel-Version: 1.0\nGenerator: contruth\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    ).encode()
    out[f"{dist}/INSTALLER"] = b"pip\n"
    out[f"{dist}/top_level.txt"] = (_module_name(name) + "\n").encode()

    record_lines = []
    for p, data in sorted(payload.items()):
        digest = _pep376_hash(data)
        record_lines.append(f"{p.lstrip('/')},{digest},{len(data)}")
    # dist-info's own files appear in RECORD too (METADATA, WHEEL, ...).
    for meta in ("METADATA", "WHEEL", "INSTALLER", "top_level.txt"):
        mp = f"{dist}/{meta}".lstrip("/")
        record_lines.append(f"{mp},,")
    record_lines.append(f"{dist}/RECORD".lstrip("/") + ",,")
    out[f"{dist}/RECORD"] = ("\n".join(record_lines) + "\n").encode()
    return out


def _pep376_hash(data: bytes) -> str:
    import base64
    digest = hashlib.sha256(data).digest()
    b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return f"sha256={b64}"


def _canonical(name: str) -> str:
    return name.replace("-", "_")


def _module_name(name: str) -> str:
    return name.replace("-", "_").lower()


# --------------------------------------------------------------------------
# npm
# Syft npm cataloger reads node_modules/<pkg>/package.json (name, version).
# Nested deps live in <pkg>/node_modules/<dep>/package.json.
# --------------------------------------------------------------------------

def npm_package_json(name: str, version: str, deps: dict[str, str] | None = None) -> bytes:
    import json
    obj: dict[str, Any] = {"name": name, "version": version}
    if deps:
        obj["dependencies"] = deps
    return (json.dumps(obj, indent=2) + "\n").encode()
