# Ground Truth for SBOM Generator Evaluation on Container Images
## Problem Formalization, Critical Survey, and Controlled-Construction Prototype Design

**Status:** Working document (v0.1) — research design for thesis/paper development
**Scope:** Container-image SBOMs; generator evaluation methodology
**Date:** June 2026

---

## 1. A Formal Model of SBOM Ground Truth

### 1.1 The central claim

> **Ground truth for an SBOM is not a property of an image. It is a property of the triple (image, component ontology, trust anchor).**

Every existing evaluation implicitly fixes one ontology and one trust anchor, usually without acknowledging it. Making the triple explicit is itself a contribution: it explains *why* prior ground truths break where they break, and it identifies the unique conditions under which sound-and-complete truth is achievable.

### 1.2 Definitions

- **Image** `I`: a filesystem (union of layers) plus configuration. Treated as a finite set of (path, bytes) pairs.
- **Component ontology** `O`: a decision rule for what counts as a component (OS package? language package? vendored copy? statically linked runtime? ML model? font?), at what granularity, under what identity scheme (purl namespace, CPE, name+version string).
- **Trust anchor** `A`: the entity or artifact whose testimony is accepted without further verification (package metadata, lock files, the build log, the image author).
- **Ground truth** `GT(I, O, A)`: the set of component claims `(identity, version, evidence)` that are true of `I` under ontology `O`, justified by anchor `A`.

### 1.3 Three semantics of "what is in the image"

| Semantics | Definition | Recoverable by | Sound when | Complete when |
|---|---|---|---|---|
| **Declarative truth** | What installed metadata claims (`/var/lib/dpkg/status`, `*.dist-info`, `apk/db/installed`) | Reading metadata | Metadata untampered AND written by an honest installer | Never above L1 (bundling invisible) |
| **Constructive truth** | What the build process introduced, witnessed during construction | Recording the build (recipes, lock files, syscall traces) | Builder + toolchain honest | Only at the **granularity of build operations** (see §1.5) |
| **Manifest truth** | What bytes are present, mapped to component identities | Inverting bytes → identity | The inversion is correct | The inversion is total |

**Key observations:**

1. The bytes→identity map is **non-injective and underdetermined**. A stripped static binary is consistent with many (name, version) hypotheses; a locally patched vendored copy has no canonical identity. Recovering manifest truth at scale *is* the SCA problem — using any tool's manifest analysis as ground truth is therefore **circular**.
2. Declarative truth is the trust assumption that an adversarial setting (tampered metadata, XZ-style insertion) explicitly violates. Any "sound oracle" that reads declarations inherits this; it is sound only on a benign-image assumption that the evaluation is supposed to be testing.
3. Constructive and manifest truth **coincide exactly for bytes the evaluator authored**. This is the formal justification for controlled construction: changing the trust anchor to the evaluator collapses the gap between "what was put in" and "what is there" — for everything the evaluator controls.

### 1.4 The impossibility statement (stated precisely)

Complete ground truth for **arbitrary wild images** is *ill-posed*, not merely difficult:

1. **Inversion without an anchor.** It requires inverting the non-injective bytes→identity map with no trusted witness to the construction.
2. **Ontology relativity.** "Complete" is defined only relative to `O`, and `O` is contested (is the Go runtime a component? tzdata? ca-certificates? an embedded model?). Two correct ground truths under different ontologies disagree.
3. **Completeness–realism tension.** The build operations that create hard cases (stripping, static linking, vendoring, multi-stage copying) are precisely the operations that erase the evidence needed to track them. Realistic hardness and external verifiability are produced by the same actions working in opposite directions.

This is a *relative* impossibility — relative to ontology and anchor — not a metaphysical one. Controlled construction works because it changes the anchor, not because it evades the theorem.

### 1.5 The granularity limit on constructive truth (the recursion problem)

Constructive truth is complete only at the granularity of the build operations that produce it. `npm install lodash` witnesses *lodash entering the image*; it does not witness lodash's interior (its bundled dependencies). To enumerate the interior, the evaluator must either:

- **(a)** trust upstream metadata (reintroducing declarative trust), or
- **(b)** perform the very analysis under test (circularity), or
- **(c)** author the interior themselves (synthetic packages — full truth, reduced realism).

This is the same criticism that kills Nix/apko/Bazel recipes as ground truth, applied one level down. **It does not go away under controlled construction; it becomes a per-component design choice.** The prototype (§5) handles it with a two-arm design.

### 1.6 Layer model and recoverability matrix

| Layer | Contents | Declarative GT | Constructive GT | Manifest GT |
|---|---|---|---|---|
| **L0** | OS package manager installs (dpkg/apk/rpm) | ✓ (if untampered) | ✓ (recipe + snapshot mirror) | ✓ (file hashes vs distro archive) |
| **L1** | Language PM installs (pip/npm/cargo) | ✓ (dist-info etc., if untampered) | ✓ (lock files) | partial |
| **L2** | Vendored / bundled interiors (npm deps inside an artifact, vendored Go modules, `.so` inside wheels) | ✗ (no metadata layer covers it) | only if evaluator assembled the bundle | only if evaluator authored the bytes |
| **L3** | Statically linked / compiled-in components | ✗ | ✓ if build witnessed (lock + build trace) | very hard (binary analysis, lossy) |
| **L4** | Runtime-loaded (dlopen, plugins, models fetched at startup) | ✗ | ✗ (not a build-time fact) | runtime observation only — **out of scope for a static image corpus; state this** |
| **L5** | Non-code artifacts (models, data, fonts, licenses) | varies | ✓ if injected by evaluator | ontology-dependent |

---

## 2. Failure-Mode Catalog (per ground-truth method)

**Declarative GT (PM databases):**
- D1. Tampered/erased metadata → silently wrong truth (the adversarial case).
- D2. Metadata present, files removed/replaced → phantom components counted as present.
- D3. Covers L0 (and partially L1) only; everything else invisible.
- D4. Honest-installer assumption: hand-placed files with hand-written metadata are indistinguishable from real installs.

**Differential analysis (pairwise tool comparison):**
- F1. Measures agreement, never correctness; consensus on a shared blind spot scores as "correct".
- F2. No false-positive measurement (no certified-absent set).
- F3. Cannot attribute *causes* of disagreement on wild images (confounders co-occur).

**Construction-based GT via existing build systems (Nix/apko/Bazel):**
- C1. Granularity limit (§1.5): pre-built artifacts have unenumerated interiors.
- C2. Build-system dependency model ≠ component ontology of SBOMs (derivation closures include build-only inputs; runtime closures miss bundled content).
- C3. Reproducibility drift: unpinned resolution makes the recipe diverge from the artifact over time.

**Sound-oracle approach:**
- O1. Declaration-reading oracles are unsound on adversarial images (D1–D2).
- O2. **However**: soundness *is* achievable for a manifestation-verified **subset** (file hashes matched against trusted upstream artifacts / reproducible rebuilds). The oracle idea should be *repositioned* (partial verified-present sets for real images, §5.8), not abandoned.

**Manual curation:**
- M1. Doesn't scale; inherits curator ontology; unrepeatable.

---

## 3. Critical Survey

| Work | Year/venue | Ground truth used | Layer | Scope | Where it breaks |
|---|---|---|---|---|---|
| Yu et al., *On the Correctness of Metadata-Based SBOM Generation* | DSN 2024 | None — differential analysis (explicitly motivated by lack of GT) | L1 (project manifests) | 7,876 projects, 4 generators; parser confusion attack; dev benchmark | F1–F3; project files as input, not images; C/C++ excluded entirely; "benchmark" is a development aid, not labeled truth |
| Bufalino et al., *SBOMproof* | arXiv:2510.05798, Oct 2025 | Declarative: `dpkg/status`, `apk/db/installed`; all Debian bookworm + Alpine 3.19 pkgs; top-20 Docker Hub images | L0 | Container images; OSS tools + AWS/GCP/Azure cloud services; pURL/SPDX conformance; "SBOM confusion" vulnerability; translation layer | D1–D4 by construction; motivated by XZ but never tests tampered metadata; nothing above L0; no soundness vs certified-absent set |
| *A Reality Check on SBOM-based Vulnerability Management* | arXiv:2511.20313, Nov 2025 | Constructive: lock files from "strong package managers" as (package, version) sets | L1 | Project builds → vulnerability management pipeline | Lock file ≠ image contents; nothing below L1; bundling invisible; weak-PM ecosystems out of scope. **Closest recent prior to constructive truth — read before claiming novelty on lock-file anchoring** |
| Benedetti et al., PIP-SBOM | arXiv:2409.06390 / ACNS, SCORED'24 | pip-resolution-based GT | L1 | Python only; downstream vulnerability detection; proposes PIP-sbom generator | Single ecosystem; resolution-based truth inherits resolver trust |
| Cofano et al. | arXiv:2409.01214 | Python ecosystem analysis | L1 | Per-package-manager issue taxonomy (T#/E#) | Survey-style; same limits |
| Balliu et al. (chains-project) | IEEE S&P Mag 2023 | Manual curation for known Java app(s) | L1/L2 partially | Java; showed even two official CycloneDX generators disagree | M1; one ecosystem; doesn't scale |
| Endor Labs (Plate & Hejderup) | 2023, industry | Maven dependency tree as reference | L1 | Java/Maven; documented discrepancies + omissions across tools | Declarative/resolution-based; single ecosystem; informal |
| sbom-observer / build-observer / observer-benchmarks | ongoing, industry OSS | eBPF trace of build (all file open/exec syscalls) → SBOM; benchmark repo with committed expected SBOMs | L0–L3 (build-time) | **Closest engineering prior art**: manifestation capture from a trusted build, productized | Self-described as "sanity check, not rigorous evaluation"; no labeled adversarial confounders; no certified-absence; syscall trace ≠ component identity (mapping still required) |
| Interlynk sbombenchmark.dev | ongoing | **None** — SBOM Quality Score (format/field completeness) | n/a | Common repos + Docker images, multiple tools | Measures document quality, not correctness vs contents; cite to show the gap, never conflate |
| RunSafe (Identify) | industry, 2024– | Build-time instrumentation (reports all opened files incl. static/dynamic libs); blog recommends informal "controlled build with known dependencies" validation | L3 (C/C++/embedded) | Build-time SBOM generator for embedded C/C++ | A *generator*, not an evaluation corpus. **The controlled-build idea is industry folklore — the contribution must be its systematization, never the idea** |
| Kishimoto et al. | MSR 2025 | Curated SBOM dataset | n/a | For SBOM **consumption** tools | Different problem (consumption, not generation) |
| Rabbi et al. | SAC 2025 | Rust project analysis | L1 | Rust generators, claim-vs-capability | Single ecosystem |

---

## 4. Novelty Positioning

### 4.1 Already claimed — do NOT present as novel

- Differential analysis of generators (Yu et al. and successors).
- Declarative L0 ground truth from PM databases on container images (SBOMproof).
- Lock-file constructive L1 ground truth (Reality Check, arXiv:2511.20313).
- eBPF/syscall observation of builds as an SBOM source (build-observer; RunSafe).
- The *informal idea* of validating tools against a controlled build with known dependencies (RunSafe blog; folklore).
- Parser/manifest injection attacks against generators (Yu et al.'s parser confusion).
- SBOM document-quality scoring (Interlynk; NTIA-minimum-elements studies).

### 4.2 Defensibly open (no post-2024 claim found; stated with uncertainty — absence of evidence)

1. **Trust-anchor-relative semantics of SBOM ground truth** (§1): the formal triple, the three truth semantics, the layer/recoverability matrix, and the precise impossibility statement. Every prior work implicitly picks one cell of the matrix; none formalizes it.
2. **A public corpus of container images with per-component labels carrying layer, evidence class, and confounder tags — including certified-absence (closed-world) labels.** No existing evaluation can measure soundness (false positives) on images because none has a certified-absent set.
3. **Metamorphic/factorial confounder design**: identical logical image ± exactly one confounder. Differential analysis on wild images cannot attribute causes (F3); differential analysis across *controlled image pairs* isolates failure modes causally. This *reframes* differential analysis rather than discarding it — a strong rhetorical position against "differential analysis already exists."
4. **Measured declaration-reader vs manifestation-observer taxonomy**: tampered-metadata images as labeled negative controls, quantifying which tools merely read declarations. SBOMproof gestures at this (XZ motivation) but never tests it.
5. **Per-layer, per-field scoring** separating name soundness from version soundness, under an explicit, published, sensitivity-analyzed identity-normalization relation (which SBOMproof's interoperability findings elevate from scoring detail to research problem).

---

## 5. Prototype Design: CONTRUTH (working name)

### 5.1 Architecture

```
recipe.yaml ──► recipe compiler ──► Dockerfile/BuildKit ──► image (OCI)
                     │
                     └────────────► ground-truth.json  (emitted from the SAME source,
                                                        BEFORE any tampering transform)
confounder transforms (recipe→recipe rewrites, each with a label-update rule)
scorer: tool SBOM × ground-truth.json × normalization relation ──► capability matrix
```

**Single-source principle:** image and truth are compiled from one recipe; truth is never *recovered* from the image, only *emitted* alongside it.

### 5.2 Image generation rules

- **Base:** `scratch` where possible; otherwise a pinned-by-digest minimal base (Wolfi / distroless) whose L0 truth is established separately and shipped as part of the corpus. Even distroless contains components (ca-certificates, tzdata, glibc variants) — enumerate them; never treat the base as empty.
- **Temporal stability:** all package sources pinned to snapshot mirrors (snapshot.debian.org, dated PyPI/npm mirrors or vendored archives) so rebuilds are byte-stable and the recipe cannot drift from the artifact (fixes C3).
- **One component per image layer:** each install step is its own layer, so `layer diff = the file set of that component`. This yields file-level manifest truth (paths + hashes) *mechanically*, without trusting any analysis tool.

### 5.3 Ground-truth schema (per component)

```json
{
  "purl": "pkg:npm/lodash@4.17.21",
  "version": "4.17.21",
  "layer": "L1",
  "evidence_class": "declared_and_manifest",
  "files": [{"path": "/app/node_modules/lodash/...", "sha256": "..."}],
  "confounders": [],
  "arm": "real",
  "interior": "unenumerated",
  "provenance": {"source": "npm@snapshot-2026-05-01", "artifact_sha256": "..."},
  "expected_detectable_by": ["metadata_reader", "file_scanner"]
}
```

- `evidence_class ∈ {declared_and_manifest, manifest_only, declared_false}` — the last marks phantom declarations (metadata present, files absent/replaced).
- `arm ∈ {real, synthetic}` — see §5.5.
- `interior ∈ {enumerated, unenumerated}` — the honest flag for the recursion problem (§1.5).
- Image-level record additionally carries: base digest + base component list, the **closed-world assertion**, and an `unattributed_files` list (§5.6).

### 5.4 Confounder catalog (recipe transforms; each updates labels, never breaks them)

| ID | Transform | Label effect | Tests |
|---|---|---|---|
| CF-1 | Strip PM metadata (delete dpkg/dist-info entry, keep files) | `declared_and_manifest → manifest_only` | declaration-readers' recall |
| CF-2 | Falsify PM metadata (rename/reversion entry) | component → `declared_false` shadow + true entry `manifest_only` | soundness of declaration-readers |
| CF-3 | Phantom declaration (metadata kept, files removed) | `declared_false` | FP on phantoms |
| CF-4 | Vendor a package into app dir (copy interior, no install) | new `manifest_only` L2 entry | bundling recall |
| CF-5 | Static-link in builder stage (Go/Rust/C with pinned go.sum / Cargo.lock / known sources), ship binary only | L3 entries, `manifest_only`, witnessed via locks at build time | binary analysis depth |
| CF-6 | Multi-stage leftovers (builder artifacts copied into final) | extra entries with `confounders:["leftover"]` | over/under-reporting of build-only content |
| CF-7 | Duplicate versions side by side (two zlibs, two lodash trees) | two entries, same name diff versions | version disambiguation |
| CF-8 | `pip install --target` / non-standard prefixes | path-variant labels | path-heuristic fragility |
| CF-9 | Wheels with bundled `.so` (auditwheel-style) | nested L2 entries | sub-artifact discovery |
| CF-10 | Symlink/chroot-style relocation of installed trees | path-variant labels | canonicalization |

### 5.5 The two-arm design (handling the recursion problem honestly)

- **Real arm:** registry-real packages (lodash, requests, zlib). Truth is claimed at the *outer* granularity only; `interior: unenumerated`. Realistic for tools that do registry lookups / hash matching — but L2 depth is not scored here.
- **Synthetic arm:** evaluator-authored packages with **fully enumerated interiors** (fabricated npm/pip packages bundling known sub-components, fabricated C libs vendored into binaries). Full L2/L3 truth — but names are not in registries or vulnerability DBs, so registry-dependent tool behavior is anomalous by construction.

**Rule: never blend the arms in a score.** Report which arm every number comes from. The arms bound tool behavior from two sides (realism vs depth); the tension is per-component and irreducible (§1.5) — design around it, do not hide it.

### 5.6 Closed-world assertion (the soundness enabler)

Because the base is pinned-by-digest with enumerated contents and every upper-layer byte enters via a recorded operation, the corpus can assert: *every file is attributed to exactly one component, the base, or the `unattributed_files` class.* The honest exceptions that force the third class:

- PM scriptlets (postinst) generating files; `ldconfig` caches; `pip`-compiled `.pyc`.
- Toolchain-injected code in static binaries (musl/libgcc/Go runtime objects).

The layer-diff catches these bytes; *attribution* of them requires rules. Keep them `unattributed` rather than faking completeness — and exclude them from FP scoring (a tool reporting the Go runtime inside a static binary is not wrong; the ontology stance is recorded, not punished).

### 5.7 Scoring methodology

- **Matching relation first:** a published, versioned purl-normalization relation (distro-qualifier handling, source-vs-binary package names, npm scoping, case/encoding). Scores reported under **strict** and **lenient** matching (sensitivity analysis), because the relation itself embeds contested identity judgments.
- **Per layer × evidence class × arm:** precision and recall on names; version scored separately as `{exact, lossy(prefix/range), wrong, absent}`.
- **Soundness:** FP rate against the certified-absent set and the `declared_false` phantoms specifically (does the tool report what only the metadata claims?).
- **Causal attribution:** metamorphic pairs (image ± one confounder) → per-confounder delta per tool.
- **Output:** a capability matrix per tool (e.g., "Syft: declaration-reader at L0/L1, version-exact, fails CF-2/CF-4; no L3"), not a single leaderboard number.
- **Difficulty tiers:** T0 clean declarative → T1 layout variance (CF-7/8/10) → T2 bundling/static (CF-4/5/6/9) → T3 adversarial (CF-1/2/3). Factorial within tiers.

### 5.8 Companion real-image corpus (partial truth, inverted claims)

Full truth on wild images is ill-posed (§1.4), so invert the claim structure:

- Build a **verified-present subset** per real image via (a) reproducible rebuilds of distro packages and (b) file-hash matching against trusted upstream artifacts. This is the *rehabilitated sound oracle*: soundness is achievable for a manifestation-verified subset; completeness never. (Reposition, don't abandon, the oracle line of work.)
- On real images: report **recall on the verified subset only**; make **no soundness claims**.
- **The validation that makes or breaks the paper:** correlation between synthetic-corpus tool rankings and verified-subset real-image rankings. Correlation ⇒ the synthetic corpus has predictive validity. No correlation ⇒ that is itself a publishable finding about synthetic benchmarks.

---

## 6. Named Blind Spots (state these before reviewers do)

| # | Blind spot | Why it exists | Mitigation / honest framing |
|---|---|---|---|
| B1 | Ecological validity: authored distribution of components & confounders ≠ wild distribution | Synthetic by design | §5.8 correlation study; never claim wild generalization without it |
| B2 | Generated files (scriptlets, .pyc, caches) | Bytes no install step directly wrote | `unattributed` class; excluded from FP scoring |
| B3 | Toolchain-injected code (musl/libgcc/Go runtime in static binaries) | Compiler decisions, not recipe decisions | Explicit ontology stance, recorded per label; any stance is attackable — sensitivity-report both |
| B4 | Confounder enumeration bias | You test the failure modes you imagined | Open catalog + community contribution process; versioned corpus |
| B5 | Normalization relation embeds identity judgments | SBOMproof showed identifiers are not interoperable | Publish relation as standalone contestable artifact; strict/lenient dual scoring |
| B6 | L4 (runtime-loaded) untested | Not a build-time fact | Declared out of scope; future runtime-observation extension |
| B7 | Synthetic-arm packages absent from registries/vuln DBs | §1.5 recursion, by construction | Two-arm reporting discipline (§5.5) |
| B8 | Benchmark contamination once public | Tools can special-case known images | Versioned corpus + private generation seed / held-out regeneration |
| B9 | Trust relocated, not removed (your toolchain, apt/pip resolvers, compilers run during build) | Constructive truth's anchor is you + toolchain | Same anchor as reproducible-builds/SLSA; say so explicitly |
| B10 | Base image truth is bootstrapped, not constructed | You didn't build glibc | Pin by digest; enumerate via reproducible-rebuild verification where possible; mark residue |

---

## 7. Reviewer #2: Strongest Objections and Defenses

**R1 — The recursion problem (the killer).** *"Your constructive truth has exactly the granularity limit you used against Nix. Installing a real package witnesses its entry, not its interior. Either you trust upstream metadata (the trust you reject) or your L2 truth covers only fabricated packages — which aren't in registries, so registry-aware tools behave anomalously. Your hardest cases are your least valid ones."*
→ Defense: two-arm design with strict reporting separation (§5.5); the tension is per-component and irreducible, and the paper *says so* (§1.5). The arms bound behavior from both sides.

**R2 — Moved trust, not removed.** *"You relocated trust from package metadata to yourself plus apt/pip/compiler decisions you record but don't verify."*
→ Defense: trust relocation **by design**, to the smallest auditable anchor available — the same anchor reproducible-builds and SLSA rest on. Stated as B9, never hidden.

**R3 — Synthetic benchmark, case-study scale.** *"Dozens of authored images, a handful of tools: results don't generalize."*
→ Defense: the §5.8 correlation study is the only real answer. Without it, expect rejection at a top venue; budget for it from day one.

**R4 — Arbiter of identity.** *"Your scorer decides that pkg:deb/debian/zlib1g matches pkg:generic/zlib. You measure agreement with your normalization, not correctness."*
→ Defense: relation published as a versioned standalone artifact; dual strict/lenient scoring; sensitivity analysis showing which conclusions survive both.

**R5 — Ontology attack.** *"Your labels take stances (Go runtime is/isn't a component; leftovers should/shouldn't be reported) that other reasonable ontologies reject."*
→ Defense: stances are *recorded fields*, not buried assumptions; scoring can be re-run under alternative ontologies because the raw labels carry the evidence, not the verdict.

**R6 — Staleness/contamination.** *"Tools update; once public, tools special-case your images."*
→ Defense: B8 — versioned releases, regenerable corpus from held-out seeds, date-stamped tool versions in all results.

---

## 8. Implementation Plan (first ~6 weeks)

1. **Week 1–2:** Recipe DSL + compiler skeleton (YAML → BuildKit + ground-truth.json); one-component-per-layer build harness; layer-diff file attribution; pinned Debian-snapshot + Wolfi bases with enumerated base truth.
2. **Week 2–3:** Confounders CF-1…CF-4 as recipe rewrites with label-update rules; T0/T1 tier images (≈20).
3. **Week 3–4:** Scorer: purl normalization relation v0 (strict/lenient), per-layer P/R, version field scoring, phantom-FP scoring. Run Syft, Trivy, Docker Scout, sbom-tool, cdxgen.
4. **Week 4–5:** CF-5…CF-10; synthetic-arm package fabricator (npm + pip + one static C case); T2/T3 images.
5. **Week 5–6:** Metamorphic-pair analysis; capability matrices; begin verified-subset pipeline for 5 real images (reproducible-rebuild hash matching) to scope the §5.8 correlation study.

**Deliverables:** corpus (versioned OCI images + ground-truth.json), recipe compiler + confounder transforms (OSS), normalization relation (standalone artifact), capability-matrix results, formal model paper section (§1 of this document).

---

## 9. Key References

- S. Yu, W. Song, X. Hu, H. Yin. *On the Correctness of Metadata-Based SBOM Generation: A Differential Analysis Approach.* DSN 2024. DOI 10.1109/DSN58291.2024.00018.
- J. Bufalino, M. Di Francesco, A. Blaise, S. Secci. *SBOMproof: Beyond Alleged SBOM Compliance for Supply Chain Security of Container Images.* arXiv:2510.05798, Oct 2025.
- *A Reality Check on SBOM-based Vulnerability Management: An Empirical Study and A Path Forward.* arXiv:2511.20313, Nov 2025.
- G. Benedetti, S. Cofano, A. Brighente, M. Conti. *The Impact of SBOM Generators on Vulnerability Assessment in Python.* arXiv:2409.06390 / ACNS 2025.
- S. Cofano, G. Benedetti, M. Dell'Amico. *SBOM Generation Tools in the Python Ecosystem: an In-Detail Analysis.* arXiv:2409.01214.
- M. Balliu et al. *Challenges of Producing Software Bill of Materials for Java.* IEEE Security & Privacy, 2023 (chains-project).
- H. Plate, J. Hejderup (Endor Labs). SBOM tool comparison studies, 2023.
- sbom-observer: build-observer (eBPF build tracing), observer-benchmarks. github.com/sbom-observer.
- Interlynk. sbombenchmark.dev / SBOM Quality Score.
- RunSafe Security. *How to Validate SBOM Accuracy for Embedded C/C++ Projects*; RunSafe Identify (build-time SBOM generation).
- R. Kishimoto et al. *A Dataset of Software Bill of Materials for Evaluating SBOM Consumption Tools.* MSR 2025.
- M.F. Rabbi, A.I. Champa, M.F. Zibran. *Claim vs. Capability: SBOM Generation Tools for Rust Projects.* SAC 2025.

*(Verify all bibliographic details against the originals before submission; arXiv versions may have been updated or published since this document was drafted.)*
