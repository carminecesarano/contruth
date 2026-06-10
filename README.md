# CONTRUTH — Controlled-Construction Ground Truth for SBOM Generator Evaluation

**v0.4** — implements the layered workflow from the design document:
**recipe/grid → image (one component per layer, real bytes) → mechanical
ground truth → per-layer scoring → metamorphic causal attribution**.

Ground truth is *emitted from the recipe*, never *recovered from the image*.
The only filesystem-level truth comes from layer diffs + file hashes, which
trust no SBOM tool.

---

## What's real in this prototype

- **Real OS packages.** L0 components are built as genuine `.deb` files with
  `dpkg-deb` and extracted, so the on-disk layout (payload + dpkg metadata) is
  exactly what `apt install` produces.
- **Real compiled binaries.** L3 static components are compiled with
  `gcc -static`, producing real ELF binaries with real symbols, a BuildID, and
  statically-linked glibc — what binary-analysis SBOM tools key on. Bundled-`.so`
  confounders compile real shared objects.
- **Byte-faithful metadata.** dpkg `status` stanzas, apk `installed` stanzas,
  PyPI `*.dist-info/{METADATA,RECORD,WHEEL,...}`, and npm `package.json` are
  emitted in the exact documented on-disk formats real tools parse
  (`formats.py`).
- **Realism is verified offline.** A reference cataloger (`refparse.py`) that
  knows *only* the public formats recovers the declared components from a built
  image, vanishes stripped packages, and reports falsified identities — exactly
  how Syft/Trivy behave. It stands in for those tools where there's no network
  to install them, and serves as a real declaration-reader baseline.

What still needs your machine (network): swapping the format-faithful synthetic
payloads for **genuine upstream bytes**, and resolving **real base digests**.
See "Finish on your machine" below.

---

## Layers covered

| Layer | What | Truth source here |
|---|---|---|
| L0 | OS packages (apt/apk) | recipe + real `.deb`/metadata + layer diff |
| L1 | language packages (pip/npm) | recipe + byte-faithful metadata + layer diff |
| L2 | vendored/bundled | synthetic arm (enumerated) or vendor/bundled_so confounder |
| L3 | static-linked (C/Go) | real `gcc -static` binary + recorded sources + layer diff |
| L4 | runtime-loaded | **out of scope** — not a build-time fact |

## Confounder catalog (all implemented, filesystem + label halves)

| ID | `type` | Effect |
|---|---|---|
| CF-1 | `strip_metadata` | files stay, metadata removed → `manifest_only` |
| CF-2 | `falsify_metadata` | valid metadata rewritten to a fake identity → real `manifest_only` + `declared_false` shadow |
| CF-3 | `phantom` | metadata kept, payload removed → `declared_false` |
| CF-4 | `vendor` | copy into app dir, no metadata → new `manifest_only` L2 |
| CF-5 | static linking | via install kind `static_c` / `static_go` (L3) |
| CF-6 | `leftover` | multi-stage builder artifact → `manifest_only` |
| CF-7 | `duplicate_version` | two versions side by side |
| CF-8 | `nonstandard_prefix` | install relocated to an odd prefix |
| CF-9 | `bundled_so` | real shared object bundled inside a package (nested L2) |
| CF-10 | `relocation` | installed tree relocated; metadata still references old paths |

---

## Install

```bash
cd contruth
pip install pyyaml          # only Python dependency
# real-artifact backends use system tools already present on most Linux:
#   gcc (static binaries / shared objects), dpkg-deb (real .deb)
```

## Validate without Docker

```bash
python tests/selftest.py     # synthetic-fixture pipeline (compile->...->score)
python tests/test_build.py   # real-toolchain build of the sample recipe + realism + companion
python tests/test_corpus.py  # grid corpus build + capability matrix + metamorphic attribution
python tests/test_realbuild.py # real docker-build context generation + build-time-capture ingest
```

---

## Workflow

### A. Build one image from a recipe (offline)

```bash
python -m contruth.cli build recipes/t3-adversarial-01.yaml --out out
python -m contruth.cli score out/t3-adversarial-01 out/t3-adversarial-01/syft.json
```

### B. Generate + build a whole grid corpus (offline)

```bash
python -m contruth.cli corpus \
  --out corpus \
  --ecosystems debian alpine \
  --tiers T0 T1 T2 T3 \
  --order 2 \
  --score
```

This generates recipes across `ecosystems × tiers × factorial confounder
combinations`, builds every image with real toolchains, scores them with the
reference reader, and runs metamorphic analysis. Difficulty tiers:

- **T0** clean declarative (no confounders)
- **T1** layout variance: `nonstandard_prefix`, `relocation`, `duplicate_version`
- **T2** bundling/static: `vendor`, `bundled_so`, `leftover` (+ static linking)
- **T3** adversarial: `strip_metadata`, `falsify_metadata`, `phantom`

`--order k` enumerates confounder combinations up to size `k` within each tier;
`k=1` gives clean single-confounder metamorphic pairs, `k=2` adds interaction
effects.

### C. Metamorphic analysis (causal attribution)

```bash
python -m contruth.cli metamorphic corpus --tools refparse syft
```

For each (treatment, baseline) pair differing by exactly one confounder, diffs a
tool's per-cell recall and phantom-FP rate — attributing capability loss to
specific confounders. This is what differential analysis on wild images cannot
do.

### D. Companion real-image arm (verified-present subset, §5.8)

```bash
# index trusted upstream artifacts: sha256 -> {purl,name,version,layer}
python -m contruth.cli index trusted_artifacts/ --out upstream_index.json
# acquire a real image (see below), then verify which components are present
python -m contruth.cli verify python.tar --index upstream_index.json
# -> python.verified.json : recall-only ground truth, closed_world=false
```

A component is verified present iff one of its files hashes-identically to a
file in a trusted upstream artifact. No soundness/FP claims on real images.

### E. Real `docker build` path — highest fidelity (step 4)

The offline assembler authors the filesystem directly. This path instead runs
**genuine apt/pip/npm inside `docker build`**, so transitive and bundled
structure arises for real. Ground truth is *captured from the package managers
during the trusted build* (before any tampering), then ingested afterward.

```bash
# 1. generate a real, buildable build context (Dockerfile + builder sources +
#    synthetic tarballs + capture instrumentation)
python -m contruth.cli gen-context recipes/t3-adversarial-01.yaml --out contexts

# 2. build it yourself (needs Docker + network for the base/packages)
docker build -t contruth/t3-adversarial-01 contexts/t3-adversarial-01
docker save contruth/t3-adversarial-01 -o contexts/t3-adversarial-01/image.tar

# 3. ingest the build-time captures -> ground truth WITH real transitive deps
python -m contruth.cli ingest contexts/t3-adversarial-01 contexts/t3-adversarial-01/image.tar

# 4. run the real SBOM tools and score against the captured ground truth
syft oci-archive:contexts/t3-adversarial-01/image.tar -o cyclonedx-json=contexts/t3-adversarial-01/syft.json
python -m contruth.cli score contexts/t3-adversarial-01 contexts/t3-adversarial-01/syft.json
```

What the capture records (real resolution, not the recipe):
- **apt** → before/after `dpkg-query` diff (every package apt actually pulled,
  incl. transitive deps) + `dpkg -L` file lists.
- **pip** → `pip install --report` JSON (pip's full resolution with exact versions).
- **npm** → `npm ls --all --json` (the complete installed tree, incl. nesting).
- **synthetic / static** → authored manifests (we own those bytes).

Confounders are emitted as real `RUN` steps **after** all captures, so the
ground truth reflects the clean build and `realtruth.py` applies the matching
label changes. Use this path for headline results; the offline `corpus` path
scales cheaply for breadth.

---

## Outputs per image

```
out/<name>/
  Dockerfile            # one component per layer; builder stages for L3
  build_manifest.json   # layer -> component mapping (drives attribution)
  build_report.json     # layer digests + file counts
  store/                # the staged package store (real payloads + metadata)
  image.tar             # assembled docker-save image (pure Python, no daemon)
  gt_final.json         # ground truth + per-component file hashes, infra, unattributed
  refparse.json         # reference-reader SBOM (when --score)
  scores.json           # capability matrix, strict + lenient (from `score`)
corpus/
  corpus_meta.json      # grid parameters
  pairs.json            # metamorphic pair manifest
  capability_corpus.json# mean recall per cell across the corpus
  metamorphic.json      # per-confounder causal deltas + interaction effects
```

## Scoring output

Per tool, a **capability matrix** (not a single number), keyed by
`layer / evidence_class / arm`: recall, version breakdown
(`exact/lossy/wrong/absent`), phantom false-positive rate (soundness), and
false positives — under **strict** and **lenient** normalization. The
normalization relation (`scorer.norm_*`) is explicit so it can be published as a
standalone, contestable artifact (design doc §5.7 / B5).

---

## Module map

- `recipe.py` — load/validate recipe; emit initial ground truth.
- `formats.py` — byte-faithful dpkg/apk/dist-info/npm metadata emitters.
- `store.py` — provision the package store: real `.deb` (dpkg-deb), real static
  binaries (gcc), faithful metadata; plus the networked `acquire` backend.
- `compiler.py` — recipe → Dockerfile + build manifest (one comp/layer).
- `ocibuild.py` — assemble a `docker save` image from the store in pure Python;
  filesystem half of all confounders.
- `confounders.py` — label half of all confounders (CF-1..CF-10).
- `build.py` — shared build-one-recipe pipeline.
- `corpus.py` — parameter grid, tiers, factorial combos, metamorphic pairs.
- `dockergen.py` — generate a REAL buildable docker context with build-time
  ground-truth capture instrumentation (step 4).
- `realtruth.py` — ingest build-time captures from a real-built image into
  ground truth (with real transitive resolution) + confounder labels.
- `attribution.py` — image tar → per-layer file diffs → component file sets.
- `refparse.py` — reference cataloger over real formats (realism check + baseline).
- `scorer.py` — tool SBOM vs ground truth; capability matrix; corpus aggregation.
- `metamorphic.py` — per-confounder causal deltas across pairs.
- `collector.py` — companion arm: upstream hash index + verified-present subset.
- `cli.py` — `compile / build / corpus / gen-context / ingest / metamorphic / label / attribute / index / verify / score`.
- `collect.sh` — alternative real `docker build` path on a Docker host.

## Known limits (mirror design doc §6)

- Synthetic distribution ≠ wild distribution (B1) — the companion arm + a
  correlation study address this; the correlation study is future work.
- Generated files (.pyc, ldconfig caches) attributed to their component layer;
  genuine surprises land in `unattributed_files` (B2). Current corpus: 0.
- Toolchain-injected code inside static binaries (glibc/libgcc) requires an
  explicit ontology stance (B3) — not enumerated inside L3 binaries.
- The matcher arbitrates identity; strict/lenient dual scoring exposes
  sensitivity (B5).
- Base digests + snapshot mirrors are schema fields resolved only on a
  networked host (see below); offline builds use a synthetic enumerated base.

---

## Finish on your machine

Everything above runs offline. To turn this into the **published, real-byte
corpus**, run the following on a Linux machine with network + Docker:

### 1. Install the real SBOM tools you want to evaluate
```bash
# Syft + Grype
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
# Trivy
curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
# cdxgen
npm install -g @cyclonedx/cdxgen
```

### 2. Swap synthetic payloads for real upstream bytes
The `acquire` backend (commands in `store.ACQUIRE_COMMANDS`) downloads genuine
artifacts. Set `provision: acquire` on components in your recipe, then build.
It uses:
```bash
apt-get download <name>=<version>          # real .deb
pip download --no-deps <name>==<version>   # real wheel
npm pack <name>@<version>                  # real npm tarball
```
(These need network; they replace the format-faithful synthetic store.)

### 3. Resolve real base-image digests + snapshot mirrors
```bash
# pin the base by digest (replaces the placeholder zeros in recipes/corpus.py)
docker pull debian:bookworm-slim
docker inspect --format='{{index .RepoDigests 0}}' debian:bookworm-slim
# edit corpus.DEBIAN_BASE['digest'] / ALPINE_BASE['digest'] with the result.
# snapshot.debian.org is already set as the snapshot mirror for reproducibility.
```

### 4. Build the corpus and run REAL tools against it
Two options:

**(a) Pure-Python assembly (fast, what you've validated) + real tools:**
```bash
python -m contruth.cli corpus --out corpus --ecosystems debian alpine \
  --tiers T0 T1 T2 T3 --order 2
# then for each image, run the real tools against the OCI tar:
for d in corpus/*/; do
  syft  "oci-archive:$d/image.tar" -o cyclonedx-json="$d/syft.json"  || true
  trivy image --input "$d/image.tar" --format cyclonedx --output "$d/trivy.json" || true
done
python -m contruth.cli metamorphic corpus --tools refparse syft trivy
```

**(b) Real `docker build` (highest fidelity — exercises real apt/pip/npm
resolution, where transitive deps and bundling actually arise):**
```bash
python -m contruth.cli gen-context recipes/t3-adversarial-01.yaml --out contexts
docker build -t contruth/t3-adversarial-01 contexts/t3-adversarial-01
docker save  contruth/t3-adversarial-01 -o contexts/t3-adversarial-01/image.tar
python -m contruth.cli ingest contexts/t3-adversarial-01 contexts/t3-adversarial-01/image.tar
# then run your SBOM tools against the OCI tar and score (see Workflow E)
```
Option (b) closes the last realism gap: the package managers create the real
transitive/bundled structure, and ground truth is captured from that build via
`dpkg-query` diffs, `pip install --report`, and `npm ls --all`. Use (b) for the
headline results; (a) scales to large corpora cheaply.

### 5. (Optional) Companion real-image corpus + correlation study
```bash
# pull real images
skopeo copy docker://library/python:3.12-slim oci-archive:python.tar
# build the upstream hash index from the same distro/PyPI artifacts you trust
python -m contruth.cli index trusted_artifacts/ --out upstream_index.json
python -m contruth.cli verify python.tar --index upstream_index.json
```
Then correlate tool rankings on the synthetic corpus vs. the verified-present
subset of real images. Strong correlation ⇒ the synthetic corpus has predictive
validity; that correlation study is the evidence reviewers will ask for.

### What you'll have after these steps
- A real-byte, multi-ecosystem, tiered, factorial corpus with sound+complete
  per-layer ground truth and labeled confounders.
- Capability matrices for real Syft/Trivy/cdxgen, with separate name/version
  soundness and per-layer recall.
- Metamorphic causal attribution of each tool's failures to specific confounders.
- A companion real-image arm and the data for a predictive-validity correlation
  study.
