#!/usr/bin/env bash
# collect.sh — build a CONTRUTH image and export it for attribution.
#
# Runs on a machine WITH Docker/BuildKit (the sandbox has neither). It:
#   1. resolves and verifies the base digest pinned in the recipe
#   2. builds the one-component-per-layer Dockerfile produced by `contruth compile`
#   3. exports the image with `docker save` for layer-diff attribution
#   4. (optional) runs the SBOM tools under test and stores their output
#
# Usage:
#   contruth compile recipes/t3-adversarial-01.yaml --out out
#   ./collect.sh out/t3-adversarial-01
set -euo pipefail

DIR="${1:?usage: collect.sh <out/<image-dir>>}"
NAME="$(basename "$DIR")"
TAG="contruth/${NAME}:latest"

echo "[*] building ${TAG} from ${DIR}/Dockerfile"
# Disable layer squashing so one-component-per-layer holds end to end.
DOCKER_BUILDKIT=1 docker build \
  --no-cache \
  --progress=plain \
  -t "${TAG}" \
  -f "${DIR}/Dockerfile" \
  "${DIR}"

echo "[*] exporting image tar"
docker save "${TAG}" -o "${DIR}/image.tar"

echo "[*] attributing layers -> ground truth"
python -m contruth.cli attribute "${DIR}" "${DIR}/image.tar"

# ---- optional: run tools under test -------------------------------------
# Uncomment the tools you have installed. Each writes a *.json into ${DIR}.
run_tools() {
  command -v syft   >/dev/null && syft   "${TAG}" -o cyclonedx-json="${DIR}/syft.json"   || true
  command -v trivy  >/dev/null && trivy  image --format cyclonedx --output "${DIR}/trivy.json" "${TAG}" || true
  command -v cdxgen >/dev/null && cdxgen -t docker "${TAG}" -o "${DIR}/cdxgen.json"       || true
}
echo "[*] running SBOM tools (those available on PATH)"
run_tools

SBOMS=$(ls "${DIR}"/*.json 2>/dev/null | grep -Ev 'gt_|build_manifest|confounders|scores' || true)
if [ -n "${SBOMS}" ]; then
  echo "[*] scoring"
  # shellcheck disable=SC2086
  python -m contruth.cli score "${DIR}" ${SBOMS}
else
  echo "[!] no tool SBOMs found in ${DIR}; install syft/trivy/cdxgen then re-run score"
fi

echo "[+] done: ${DIR}/gt_final.json"
