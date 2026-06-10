"""Compile a recipe into a Dockerfile plus a step->component manifest.

Core design rule (§5.2): ONE COMPONENT PER IMAGE LAYER. Every install step
gets its own RUN/COPY layer, so a layer diff equals the file set of exactly
one component. We never trust a tool to tell us what a layer contains — the
filesystem diff is mechanical ground truth.

Infra steps (apt-get update, cleanup) are tagged so their files land in the
`infra_files` bucket rather than being attributed to a component.
"""

from __future__ import annotations

from typing import Any


def compile_dockerfile(recipe: dict[str, Any]) -> tuple[str, list[dict]]:
    """Return (dockerfile_text, layer_manifest).

    layer_manifest maps each emitted layer (in order) to either a component id
    or the sentinel "__infra__"/"__base__".
    """
    lines: list[str] = []
    manifest: list[dict] = []

    base = recipe["base"]
    lines.append(f"# syntax=docker/dockerfile:1")

    # Builder stages for components that compile artifacts (e.g. static_go).
    # Truth for these is recorded from the pinned lockfile at authoring time,
    # not recovered from the binary (design doc L3).
    for comp in recipe["components"]:
        if comp["install"]["kind"] == "static_go":
            spec = comp["install"]
            src = spec.get("source_dir", f"builders/{comp['id']}")
            builder_base = spec.get("builder_image", "golang:1.22")
            binp = spec["binary_path"]
            lines.append(f"FROM {builder_base} AS builder")
            lines.append(f"COPY {src}/ /src/")
            lines.append("WORKDIR /src")
            # CGO disabled -> fully static; build is reproducible given go.sum.
            lines.append(
                f"RUN CGO_ENABLED=0 go build -trimpath -o {binp} ./... "
            )

    lines.append(f"FROM {base['image']}@{base['digest']} AS base")
    manifest.append({"layer_role": "__base__", "component_id": None})

    # A single infra layer for package indices, isolated so its files do not
    # pollute component attribution.
    pre = recipe.get("pre_steps", [])
    if pre:
        lines.append("RUN " + " && ".join(pre))
        manifest.append({"layer_role": "__infra__", "component_id": None})

    for comp in recipe["components"]:
        cid = comp["id"]
        run = _install_command(comp)
        # Each component is exactly one layer.
        lines.append(f"# component: {cid}")
        if run["type"] == "RUN":
            lines.append("RUN " + run["body"])
        elif run["type"] == "COPY":
            lines.append(run["body"])
        manifest.append({"layer_role": "component", "component_id": cid})

    df = "\n".join(lines) + "\n"
    return df, manifest


def _install_command(comp: dict[str, Any]) -> dict[str, str]:
    kind = comp["install"]["kind"]
    spec = comp["install"]

    if kind == "apt":
        pkg = spec.get("spec", f"{comp['name']}={comp['version']}")
        # --no-install-recommends keeps the layer to exactly the requested pkg
        # (transitive deps become their own components or are pinned explicitly).
        return {
            "type": "RUN",
            "body": (
                f"apt-get install -y --no-install-recommends {pkg} "
                f"&& rm -rf /var/lib/apt/lists/*"
            ),
        }
    if kind == "apk":
        pkg = spec.get("spec", f"{comp['name']}={comp['version']}")
        return {"type": "RUN", "body": f"apk add --no-cache {pkg}"}
    if kind == "pip":
        target = spec.get("target", "")
        target_flag = f"--target {target} " if target else ""
        pkg = spec.get("spec", f"{comp['name']}=={comp['version']}")
        return {"type": "RUN", "body": f"pip install --no-cache-dir {target_flag}{pkg}"}
    if kind == "npm":
        prefix = spec.get("prefix", "/app")
        pkg = spec.get("spec", f"{comp['name']}@{comp['version']}")
        return {
            "type": "RUN",
            "body": f"mkdir -p {prefix} && cd {prefix} && npm install --no-save {pkg}",
        }
    if kind == "synthetic":
        # Synthetic-arm package: we author the bytes, so its interior is fully
        # enumerated truth. For a real docker build the recipe ships a local
        # tarball; the offline assembler uses the staged store instead.
        src = spec.get("local_archive", f"artifacts/{comp.get('name', comp['id'])}.tar.gz")
        dest = spec.get("dest", "/opt")
        return {"type": "COPY", "body": f"COPY {src} {dest}/"}
    if kind in ("static_go", "static_c"):
        # Built in a builder stage; only the binary ships. L3 truth comes from
        # the pinned lockfile (go.sum / recorded sources) at authoring time,
        # not from the binary.
        binary = spec["binary_path"]
        return {"type": "COPY", "body": f"COPY --from=builder {binary} {binary}"}

    raise ValueError(f"unsupported install kind {kind}")
