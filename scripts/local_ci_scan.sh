#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Y2038.com LLC
#
# Reproduce the CI scan locally: install and verify the pinned scanner, validate the
# target config, scan from a temporary directory, check the report, and assemble the
# three artifact files. The event details recorded in provenance (workflow_dispatch,
# repository local/tacs-ci-demo) are illustrative, not GitHub-generated provenance.
# The working tree must be clean so that the scanned files are those of HEAD.
#
# Environment: PYTHON (default python3, must be 3.12+), TACS_VENV (reuse an existing
# virtual environment), TACS_WORK_DIR (a directory without results from an earlier
# run). Relative paths are resolved from the repository root. The work directory
# is kept after the run.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

workflow=.github/workflows/tacs-scan.yml
revision="$(sed -n 's/^  TACS_REVISION: \([0-9a-f]\{40\}\)$/\1/p' "$workflow")"
if [ -z "$revision" ]; then
  echo "error: no full TACS_REVISION found in $workflow" >&2
  exit 1
fi
checkout="$(git rev-parse --verify HEAD)"
if [ -n "$(git status --porcelain)" ]; then
  echo "error: the working tree has uncommitted or untracked changes, so the scan would" >&2
  echo "not match revision $checkout. Commit or stash them first; the quick scan in" >&2
  echo "README.md remains available for scanning working-tree modifications." >&2
  exit 1
fi

# Same values as the workflow's env block.
scan_root=src
env_config=.tacs/target.env_config.json
min_risk=medium

work="${TACS_WORK_DIR:-$(mktemp -d)}"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
for previous in scan output artifact summary.md; do
  if [ -e "$work/$previous" ]; then
    echo "error: $work already holds results from an earlier run; choose another TACS_WORK_DIR" >&2
    exit 1
  fi
done
venv="${TACS_VENV:-$work/venv}"
if [ ! -x "$venv/bin/tacs" ]; then
  "${PYTHON:-python3}" -m venv "$venv"
  "$venv/bin/python" -m pip install --quiet --upgrade pip
  "$venv/bin/python" -m pip install --quiet \
    "time-assurance-code-scanner @ git+https://github.com/y2038-com/time_assurance_code_scanner.git@${revision}"
fi
venv="$(cd "$venv" && pwd)"
helper=("$venv/bin/python" .github/scripts/tacs_report.py)

"${helper[@]}" verify-install --expected-revision "$revision"
"${helper[@]}" validate-env "$env_config"
rules="$("${helper[@]}" rules-path)"

mkdir "$work/scan" "$work/output"
(
  cd "$work/scan"
  "$venv/bin/tacs" scan \
    --root "$repo/$scan_root" \
    --rules "$rules" \
    --env-config "$repo/$env_config" \
    --llm none \
    --min-risk "$min_risk" \
    --out "$work/output/findings.json"
)

"${helper[@]}" finalize \
  --report "$work/output/findings.json" \
  --env-config "$env_config" \
  --scan-root "$scan_root" \
  --expected-tacs-revision "$revision" \
  --repository local/tacs-ci-demo \
  --checkout-sha "$checkout" \
  --pr-head-sha "" \
  --event-name workflow_dispatch \
  --min-risk "$min_risk" \
  --artifact-name local \
  --artifact-dir "$work/artifact" \
  --summary-out "$work/summary.md"
"${helper[@]}" verify-artifact --artifact-dir "$work/artifact"

cat "$work/summary.md"
echo
echo "Artifact files: $work/artifact"
