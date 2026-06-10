# CONTRUTH — Full Reproduction Runbook

Every command, start to finish, to install dependencies and run the SBOM
generator-evaluation experiment. Copy-paste top to bottom.

- Commands use `python3` (works whether or not you also have a `python` alias).
- The **offline** stages (0–3) need only Python + `gcc` + `dpkg-deb`.
- The **real-tool** stages (4–8) need Docker + network + Syft/Trivy.
- A note on `sudo`: in `curl ... | sudo sh`, `sudo` goes on the `sh`, not on
  `curl` — otherwise the install writes to `/usr/local/bin` as a non-root user
  and fails.

---

## 0. Unpack and locate the project root

The archive nests a project-root folder named `contruth` that contains the
Python package, also named `contruth`. All `-m contruth.cli` commands must run
from the **project root** (the folder that *contains* the inner `contruth/`).

```bash
# from wherever you downloaded the archive:
tar xzf contruth-v0.4.tar.gz       # or: unzip contruth-v0.4.zip
cd contruth                        # enter the project root

# sanity check — this must succeed (no error) before continuing:
ls contruth/__init__.py
# and `ls` here should show:  README.md  collect.sh  contruth  recipes  tests
```

If `ls contruth/__init__.py` errors, you are at the wrong level:
- see `__init__.py cli.py attribution.py ...` → you are too deep → `cd ..`
- see a single `contruth` folder → too high → `cd contruth`

---

## 1. Install Python dependency

```bash
pip3 install pyyaml
# (system tools gcc and dpkg-deb are used for real offline artifacts;
#  they ship with most Linux. Check: `gcc --version` and `dpkg-deb --version`.)
```

---

## 2. Validate the engine offline (no Docker, no network)

All four must print `[PASS]`.

```bash
python3 tests/selftest.py
python3 tests/test_build.py
python3 tests/test_corpus.py
python3 tests/test_realbuild.py
```

---

## 3. Generate + build + score the grid corpus (offline)

Builds ~44 images across 2 ecosystems × 4 difficulty tiers × factorial
confounder pairs, scores them with the built-in reference declaration-reader,
and runs metamorphic causal analysis.

```bash
python3 -m contruth.cli corpus --out corpus \
  --ecosystems debian alpine \
  --tiers T0 T1 T2 T3 \
  --order 2 \
  --score
```

Read the results:
```bash
cat corpus/capability_corpus.json   # mean recall per layer / evidence-class
cat corpus/metamorphic.json         # which confounder causally breaks what
cat corpus/pairs.json               # baseline <-> treatment pair manifest
```

This is a complete, self-contained result with the reference reader. Stages
4–8 add real third-party tools.

---

## 4. Install the real SBOM tools under test (needs network)

```bash
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh \
  | sudo sh -s -- -b /usr/local/bin
curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
  | sudo sh -s -- -b /usr/local/bin
sudo npm install -g @cyclonedx/cdxgen

# verify:
syft version && trivy --version && cdxgen --version
```

No-sudo alternative (installs into your home dir):
```bash
mkdir -p ~/.local/bin
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh \
  | sh -s -- -b ~/.local/bin
curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
  | sh -s -- -b ~/.local/bin
export PATH="$HOME/.local/bin:$PATH"   # add to ~/.bashrc to persist
```

---

## 5. Pin real base-image digests (needs Docker)

Replace the placeholder digests in `contruth/corpus.py`
(`DEBIAN_BASE['digest']`, `ALPINE_BASE['digest']`).

```bash
docker pull debian:bookworm-slim
docker inspect --format='{{index .RepoDigests 0}}' debian:bookworm-slim
docker pull alpine:3.19
docker inspect --format='{{index .RepoDigests 0}}' alpine:3.19
# edit contruth/corpus.py with the two digests printed above.
```

---

## 6. Real `docker build` path — highest-fidelity images (needs Docker + network)

Use this for the real-tool comparison. These images are genuine (real
apt/pip/npm resolution), so Syft/Trivy read them exactly as they would any
production image, and ground truth is captured from the trusted build.

```bash
# generate a real, buildable context for a recipe
python3 -m contruth.cli gen-context recipes/t3-adversarial-01.yaml --out contexts

# build it and export as a docker-save tar
docker build -t contruth/t3-adversarial-01 contexts/t3-adversarial-01
docker save  contruth/t3-adversarial-01 -o contexts/t3-adversarial-01/image.tar

# ingest build-time captures -> ground truth (incl. real transitive deps)
python3 -m contruth.cli ingest \
  contexts/t3-adversarial-01 contexts/t3-adversarial-01/image.tar
```

---

## 7. Run the real tools and score (per real-built image)

Note: my images are `docker save` format, so Syft uses the `docker-archive:`
scheme (NOT `oci-archive:`).

```bash
D=contexts/t3-adversarial-01

syft  "docker-archive:${D}/image.tar" -o cyclonedx-json="${D}/syft.json"
trivy image --input "${D}/image.tar" --format cyclonedx --output "${D}/trivy.json"
# cdxgen does NOT accept docker-archive:; point it at the image you loaded into
# Docker (the `docker build -t contruth/<name>` tag), or skip it.
cdxgen -t docker "contruth/t3-adversarial-01:latest" -o "${D}/cdxgen.json" || true

# score is tolerant: it skips any SBOM that is missing or unparseable, so a
# failed cdxgen will not abort scoring of syft/trivy.
python3 -m contruth.cli score "${D}" \
  "${D}/syft.json" "${D}/trivy.json" "${D}/cdxgen.json"
cat "${D}/scores.json"
```

To run the real-build path across the WHOLE grid (not just the one sample
recipe), first materialize the grid as recipe files, then loop over them:

```bash
# 1. write every grid recipe to recipes/generated/*.yaml (+ pairs.json)
python3 -m contruth.cli gen-recipes --out recipes/generated \
  --ecosystems debian alpine --tiers T0 T1 T2 T3 --order 2

# 2. build + ingest + score each one with the real tools
for r in recipes/generated/*.yaml; do
  name=$(python3 -c "import yaml,sys;print(yaml.safe_load(open(sys.argv[1]))['name'])" "$r")
  # Docker tags must be lowercase and contain no '+'; sanitize for the tag only.
  tag="contruth/$(echo "$name" | tr 'A-Z' 'a-z' | tr '+' '_')"
  python3 -m contruth.cli gen-context "$r" --out contexts
  docker build -t "$tag" "contexts/$name"
  docker save  "$tag" -o "contexts/$name/image.tar"
  python3 -m contruth.cli ingest "contexts/$name" "contexts/$name/image.tar"
  syft  "docker-archive:contexts/$name/image.tar" -o cyclonedx-json="contexts/$name/syft.json"  || true
  trivy image --input "contexts/$name/image.tar" --format cyclonedx --output "contexts/$name/trivy.json" || true
  python3 -m contruth.cli score "contexts/$name" \
    "contexts/$name/syft.json" "contexts/$name/trivy.json"
done

# 3. metamorphic analysis over the real-built corpus (uses gen-recipes' pairs.json)
cp recipes/generated/pairs.json contexts/pairs.json
python3 -m contruth.cli metamorphic contexts --tools refparse syft trivy
```

Note: `recipes/` ships with a single hand-authored sample (`t3-adversarial-01.yaml`)
that documents the schema. The *many* images come from the grid — either via
`contruth corpus` (offline, fast, reference-reader scored) or, for real
Syft/Trivy at grid scale, via `gen-recipes` + the loop above.

---

## 8. Metamorphic causal attribution across the corpus

After scoring, attribute each tool's capability loss to specific confounders.

```bash
python3 -m contruth.cli metamorphic corpus --tools refparse syft trivy
cat corpus/metamorphic.json
```

---

## 9. (Optional) Companion real-image arm + predictive-validity study

```bash
# pull a real public image
skopeo copy docker://library/python:3.12-slim oci-archive:python.tar
#   (or: docker pull python:3.12-slim && docker save python:3.12-slim -o python.tar)

# build an upstream hash index from trusted artifacts you control
python3 -m contruth.cli index trusted_artifacts/ --out upstream_index.json

# verify which components are genuinely present (recall-only, no FP claims)
python3 -m contruth.cli verify python.tar --index upstream_index.json
cat python.verified.json
```

Then correlate tool rankings on the synthetic corpus vs. the verified-present
subset of real images. Strong correlation = the synthetic corpus has
predictive validity (the evidence reviewers will ask for).

---

## Notes / gotchas

- **`ModuleNotFoundError: No module named 'contruth'`** → you are not in the
  project root. Re-check Stage 0 (`ls contruth/__init__.py` must succeed).
  Or run from anywhere with: `PYTHONPATH=/abs/path/to/contruth python3 -m contruth.cli ...`
- **Syft "could not determine source"** → use `docker-archive:` not
  `oci-archive:` (Stage 7).
- **Offline corpus + real tools:** the Stage-3 images are tuned for the built-in
  reference reader and exact layer-diff ground truth; real Syft/Trivy OS
  detection may under-read them (e.g. Alpine OS, apk db path). For the real-tool
  comparison use the Stage-6 real-build images. (The offline corpus is for the
  reference-reader baseline and for scale.)
- **apt/apk version pins & "Version not found" / base-resident packages:** the
  generated Dockerfile installs OS packages by NAME (no `=version`) and captures
  whatever the distro resolves, because distro repos keep only the current
  point-release and some packages (e.g. zlib1g) already ship in the base image.
  Ground truth is captured from the build, so the real installed version is
  recorded. For a fully reproducible published corpus, point sources.list at
  snapshot.debian.org (`recipe.base.snapshot`) and pin versions verified with
  `apt-cache madison <pkg>`. (pip/npm pins are kept — those registries retain
  old versions.)
- **Toolchain isolation (no contamination):** pip and npm components are built
  in throwaway `python:3.12-slim` / `node:20-slim` stages; only the installed
  artifacts (site-packages, node_modules) are copied into the final image, so
  the scanned image is not polluted by python3/npm and their dependency trees.
  Separately, packages a tool reports that are NOT in your ground truth are
  bucketed as `unmodeled` (not false positives), so recall/precision on your
  modeled components are unaffected regardless.
- **Two open items by design** (documented in README "Known limits"): the
  predictive-validity correlation study (Stage 9 produces the data; the analysis
  is yours), and the ontology decision on toolchain-injected code (glibc/libgcc)
  inside static binaries, which is not enumerated in the labels.
