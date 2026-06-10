"""CONTRUTH command-line orchestrator.

Construction arm (synthetic corpus), no Docker needed:
  compile    recipe.yaml -> Dockerfile, build_manifest.json, gt_initial.json
  build      stage store + assemble image.tar offline + label + attribute -> gt_final.json
  score      gt_final.json + tool SBOM(s) -> capability matrix

(Lower-level steps still available: `label`, `attribute`.)

Companion arm (real images, design doc §5.8):
  index      trusted artifacts dir -> upstream_index.json (sha256 -> claim)
  verify     real image.tar + index -> verified-present subset (recall-only GT)
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from contruth import (
    attribution,
    build as build_mod,
    collector,
    compiler,
    confounders,
    corpus as corpus_mod,
    dockergen,
    metamorphic,
    ocibuild,
    realtruth,
    recipe as recipe_mod,
    refparse,
    scorer,
    store as store_mod,
)


def cmd_compile(args) -> None:
    rec = recipe_mod.load_recipe(args.recipe)
    out = pathlib.Path(args.out) / rec["name"]
    out.mkdir(parents=True, exist_ok=True)

    df, manifest = compiler.compile_dockerfile(rec)
    (out / "Dockerfile").write_text(df, encoding="utf-8")
    recipe_mod.dump_json(manifest, out / "build_manifest.json")

    gt = recipe_mod.initial_ground_truth(rec)
    recipe_mod.dump_json(gt, out / "gt_initial.json")
    recipe_mod.dump_json(rec.get("confounders", []), out / "confounders.json")
    print(f"compiled {rec['name']} -> {out}")
    print(f"  Dockerfile, build_manifest.json, gt_initial.json, confounders.json")


def cmd_label(args) -> None:
    base = pathlib.Path(args.dir)
    gt = json.loads((base / "gt_initial.json").read_text())
    confs = json.loads((base / "confounders.json").read_text())
    labeled = confounders.apply_labels(gt, confs)
    recipe_mod.dump_json(labeled, base / "gt_labeled.json")
    print(f"labeled {gt['image_name']}: {len(confs)} confounder(s) applied")


def cmd_build(args) -> None:
    """Offline, end-to-end single image: store -> image -> label -> attribute."""
    rec = recipe_mod.load_recipe(args.recipe)
    out = pathlib.Path(args.out) / rec["name"]
    gt = build_mod.build_recipe(rec, out)
    a = gt["attribution"]
    print(f"built + attributed {rec['name']} ({a['n_layers']} layers, offline)")
    print(
        f"  components files={a['n_component_files']} infra={a['n_infra_files']} "
        f"unattributed={a['n_unattributed']}"
    )
    print(f"  image: {out/'image.tar'}   ground truth: {out/'gt_final.json'}")
    if a["n_unattributed"]:
        print("  WARNING: unattributed files present — inspect gt_final.json")


def cmd_corpus(args) -> None:
    """Generate + build a whole corpus from a parameter grid, then (optionally)
    score with the built-in reference cataloger and run metamorphic analysis."""
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    recipes, pairs = corpus_mod.generate_corpus(
        ecosystems=args.ecosystems,
        tiers=args.tiers,
        max_combo_order=args.order,
    )
    recipe_mod.dump_json(pairs, out / "pairs.json")
    recipe_mod.dump_json(
        {"n_recipes": len(recipes), "n_pairs": len(pairs),
         "ecosystems": args.ecosystems, "tiers": args.tiers, "order": args.order},
        out / "corpus_meta.json",
    )
    print(f"generating corpus: {len(recipes)} images, {len(pairs)} metamorphic pairs")

    ok = 0
    for rec in recipes:
        try:
            gt = build_mod.build_recipe(rec, out / rec["name"])
            if gt["attribution"]["n_unattributed"]:
                print(f"  [warn] {rec['name']}: unattributed files")
            ok += 1
        except Exception as e:  # keep going; report at end
            print(f"  [FAIL] {rec['name']}: {e}")
    print(f"built {ok}/{len(recipes)} images -> {out}")

    if args.score:
        tools = ["refparse"]
        # per-image scores via reference cataloger
        for rec in recipes:
            d = out / rec["name"]
            if not (d / "gt_final.json").exists():
                continue
            comps_raw = refparse.catalog_image(d / "image.tar")
            refparse.write_cyclonedx(comps_raw, d / "refparse.json")
        # corpus capability aggregate + metamorphic deltas
        agg = scorer.aggregate_corpus(out, [r["name"] for r in recipes], tools)
        recipe_mod.dump_json(agg, out / "capability_corpus.json")
        meta = metamorphic.analyze_pairs(out, pairs, tools)
        recipe_mod.dump_json(meta, out / "metamorphic.json")
        _print_corpus_summary(agg, meta)


def cmd_metamorphic(args) -> None:
    out = pathlib.Path(args.dir)
    pairs = json.loads((out / "pairs.json").read_text())
    meta = metamorphic.analyze_pairs(out, pairs, args.tools)
    recipe_mod.dump_json(meta, out / "metamorphic.json")
    _print_metamorphic(meta)


def _print_corpus_summary(agg, meta) -> None:
    print("\n=== corpus capability (mean recall by layer/evidence, reference reader) ===")
    for tool, cells in agg["mean_recall"].items():
        print(f"\n{tool}")
        for cell, r in sorted(cells.items()):
            print(f"  {cell:40s} mean recall={r}")
    _print_metamorphic(meta)


def _print_metamorphic(meta) -> None:
    print("\n=== metamorphic: single-confounder soundness delta (phantom FP introduced) ===")
    for ctype, tools in meta["single_confounder_soundness_delta"].items():
        for tool, d in tools.items():
            if d:
                print(f"  {ctype:20s} {tool:10s} +{d} phantom FP rate")
    print(f"  ({meta['n_pairs']} pairs, {len(meta.get('interaction_effects', []))} interaction obs)")


def cmd_gen_context(args) -> None:
    """Generate a REAL buildable docker context (step 4). Build it yourself with
    `docker build`, then `contruth ingest`."""
    rec = recipe_mod.load_recipe(args.recipe)
    ctx = pathlib.Path(args.out) / rec["name"]
    dockergen.generate_context(rec, ctx)
    print(f"generated real build context -> {ctx}")
    print(f"  build:  docker build -t contruth/{rec['name']} {ctx}")
    print(f"  export: docker save contruth/{rec['name']} -o {ctx}/image.tar")
    print(f"  ingest: python -m contruth.cli ingest {ctx} {ctx}/image.tar")


def cmd_ingest(args) -> None:
    """Ingest build-time captured truth from a real-built image into gt_final."""
    ctx = pathlib.Path(args.context)
    rec = json.loads((ctx / "recipe.json").read_text())
    gt = realtruth.ingest(pathlib.Path(args.image_tar), rec)
    recipe_mod.dump_json(gt, ctx / "gt_final.json")
    n = len(gt["components"])
    print(f"ingested {rec['name']}: {n} components captured from the real build")
    print(f"  (includes real transitive resolution) -> {ctx/'gt_final.json'}")


def cmd_gen_recipes(args) -> None:
    """Materialize the grid as individual YAML recipe files, so the real
    docker-build path (gen-context -> build -> ingest) can cover the whole grid,
    not just the hand-authored sample. Also writes pairs.json for metamorphic
    analysis over the real-built corpus."""
    import yaml
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    recipes, pairs = corpus_mod.generate_corpus(
        ecosystems=args.ecosystems,
        tiers=args.tiers,
        max_combo_order=args.order,
    )
    for rec in recipes:
        (out / f"{rec['name']}.yaml").write_text(
            yaml.safe_dump(rec, sort_keys=False), encoding="utf-8"
        )
    recipe_mod.dump_json(pairs, out / "pairs.json")
    print(f"wrote {len(recipes)} recipe files -> {out}")
    print(f"  pair manifest -> {out/'pairs.json'} ({len(pairs)} metamorphic pairs)")
    print(f"  next: loop gen-context/build/ingest/score over {out}/*.yaml")


def cmd_index(args) -> None:
    idx = collector.build_upstream_index(
        pathlib.Path(args.artifacts), pathlib.Path(args.out)
    )
    print(f"indexed {len(idx)} upstream file hashes -> {args.out}")


def cmd_verify(args) -> None:
    index = json.loads(pathlib.Path(args.index).read_text())
    gt = collector.verified_present_subset(pathlib.Path(args.image_tar), index)
    out = pathlib.Path(args.image_tar).with_suffix(".verified.json")
    recipe_mod.dump_json(gt, out)
    cov = gt["coverage"]
    print(
        f"verified {gt['image_name']}: {cov['components_verified']} components "
        f"({cov['files_matched']}/{cov['files_total']} files matched upstream)"
    )
    print(f"  recall-only ground truth -> {out}")


def cmd_attribute(args) -> None:
    base = pathlib.Path(args.dir)
    gt = json.loads((base / "gt_labeled.json").read_text())
    manifest = json.loads((base / "build_manifest.json").read_text())
    gt = attribution.attribute(pathlib.Path(args.image_tar), manifest, gt)
    recipe_mod.dump_json(gt, base / "gt_final.json")
    a = gt["attribution"]
    print(
        f"attributed {gt['image_name']}: {a['n_component_files']} component files, "
        f"{a['n_infra_files']} infra, {a['n_unattributed']} unattributed"
    )
    if a["n_unattributed"]:
        print("  WARNING: unattributed files present — inspect gt_final.json")


def cmd_score(args) -> None:
    base = pathlib.Path(args.dir)
    gt = json.loads((base / "gt_final.json").read_text())
    results = {}
    for sbom_path in args.sboms:
        p = pathlib.Path(sbom_path)
        tool = p.stem
        if not p.exists():
            print(f"  [skip] {sbom_path}: file not found (tool may have failed to run)")
            continue
        try:
            comps = scorer.parse_tool_sbom(p)
        except Exception as e:
            print(f"  [skip] {sbom_path}: could not parse ({e})")
            continue
        results[tool] = scorer.score_both(gt, comps)
    if not results:
        print("no scoreable SBOMs were provided; nothing written.")
        return
    out = base / "scores.json"
    recipe_mod.dump_json(results, out)
    _print_capability_matrix(gt, results)
    print(f"\nwrote {out}")


def _print_capability_matrix(gt, results) -> None:
    print(f"\n=== Capability matrix: {gt['image_name']} (tier {gt['tier']}) ===")
    for tool, both in results.items():
        s = both["strict"]
        l = both["lenient"]
        print(f"\n{tool}")
        cells = sorted(set(s["matrix"]) | set(l["matrix"]))
        for cell in cells:
            sr = s["matrix"].get(cell, {}).get("recall", "-")
            lr = l["matrix"].get(cell, {}).get("recall", "-")
            sv = s["matrix"].get(cell, {}).get("version", {})
            print(f"  {cell:38s} recall strict={sr} lenient={lr}  ver={sv}")
        print(
            f"  soundness: phantom FP rate "
            f"strict={s['soundness']['phantom_fp_rate']} "
            f"lenient={l['soundness']['phantom_fp_rate']}  "
            f"| FP strict={s['false_positives']} lenient={l['false_positives']}"
        )


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="contruth")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("compile")
    c.add_argument("recipe")
    c.add_argument("--out", default="out")
    c.set_defaults(func=cmd_compile)

    b = sub.add_parser("build", help="offline: stage+assemble+label+attribute one recipe")
    b.add_argument("recipe")
    b.add_argument("--out", default="out")
    b.set_defaults(func=cmd_build)

    co = sub.add_parser("corpus", help="generate + build a whole grid corpus")
    co.add_argument("--out", default="corpus")
    co.add_argument("--ecosystems", nargs="+", default=["debian"])
    co.add_argument("--tiers", nargs="+", default=["T0", "T1", "T2", "T3"])
    co.add_argument("--order", type=int, default=2, help="max confounder combo order")
    co.add_argument("--score", action="store_true", help="score with reference reader + metamorphic")
    co.set_defaults(func=cmd_corpus)

    gr = sub.add_parser("gen-recipes", help="materialize the grid as YAML recipe files (for the real-build path)")
    gr.add_argument("--out", default="recipes/generated")
    gr.add_argument("--ecosystems", nargs="+", default=["debian"])
    gr.add_argument("--tiers", nargs="+", default=["T0", "T1", "T2", "T3"])
    gr.add_argument("--order", type=int, default=2)
    gr.set_defaults(func=cmd_gen_recipes)

    gc = sub.add_parser("gen-context", help="generate a REAL buildable docker context (step 4)")
    gc.add_argument("recipe")
    gc.add_argument("--out", default="contexts")
    gc.set_defaults(func=cmd_gen_context)

    ig = sub.add_parser("ingest", help="ingest build-time captured truth from a real-built image")
    ig.add_argument("context")
    ig.add_argument("image_tar")
    ig.set_defaults(func=cmd_ingest)

    mm = sub.add_parser("metamorphic", help="per-confounder causal deltas over a built corpus")
    mm.add_argument("dir")
    mm.add_argument("--tools", nargs="+", default=["refparse"])
    mm.set_defaults(func=cmd_metamorphic)

    l = sub.add_parser("label")
    l.add_argument("dir")
    l.set_defaults(func=cmd_label)

    a = sub.add_parser("attribute")
    a.add_argument("dir")
    a.add_argument("image_tar")
    a.set_defaults(func=cmd_attribute)

    ix = sub.add_parser("index", help="build upstream hash index from trusted artifacts")
    ix.add_argument("artifacts")
    ix.add_argument("--out", default="upstream_index.json")
    ix.set_defaults(func=cmd_index)

    v = sub.add_parser("verify", help="real image -> verified-present subset")
    v.add_argument("image_tar")
    v.add_argument("--index", required=True)
    v.set_defaults(func=cmd_verify)

    s = sub.add_parser("score")
    s.add_argument("dir")
    s.add_argument("sboms", nargs="+")
    s.set_defaults(func=cmd_score)

    args = p.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
