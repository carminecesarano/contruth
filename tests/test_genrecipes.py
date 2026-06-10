"""Verify `gen-recipes` emits well-formed recipe files for the real-build path.

Every emitted YAML must (a) load through the schema validator and (b) generate
a valid real-build context. Also checks the pair manifest is written.

Run: python tests/test_genrecipes.py
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from contruth import corpus, dockergen, recipe as recipe_mod


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        out = pathlib.Path(td) / "generated"
        out.mkdir(parents=True)
        recipes, pairs = corpus.generate_corpus(
            ecosystems=["debian", "alpine"], tiers=["T0", "T1", "T2", "T3"], max_combo_order=2
        )
        for rec in recipes:
            (out / f"{rec['name']}.yaml").write_text(yaml.safe_dump(rec, sort_keys=False))
        recipe_mod.dump_json(pairs, out / "pairs.json")

        files = sorted(out.glob("*.yaml"))
        assert len(files) == len(recipes), (len(files), len(recipes))

        # every emitted recipe loads (validates) and generates a context
        for f in files:
            rec = recipe_mod.load_recipe(f)        # raises on invalid schema
            ctx = pathlib.Path(td) / "ctx" / rec["name"]
            dockergen.generate_context(rec, ctx)   # raises on generation error
            assert (ctx / "Dockerfile").exists()

        # pair manifest references only emitted recipe names
        names = {r["name"] for r in recipes}
        loaded_pairs = json.loads((out / "pairs.json").read_text())
        for p in loaded_pairs:
            assert p["baseline"] in names and p["treatment"] in names

        print(f"[ok] {len(files)} emitted recipes all load + generate contexts")
        print(f"[ok] pair manifest consistent ({len(loaded_pairs)} pairs)")

    print("\n[PASS] gen-recipes round-trip validated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
