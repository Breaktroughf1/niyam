#!/usr/bin/env bash
# Read-only GCP evidence collection for Niyam (needs roles/logging.viewer).
# Usage: collect-gcp.sh <out-dir> <project-id>
set -euo pipefail
out="${1:?usage: collect-gcp.sh <out-dir> <project-id>}"; project="${2:?project id required}"
mkdir -p "$out/gcp"
gcloud logging buckets list --project "$project" --location=- --format=json > "$out/gcp/logging-buckets-$project.json"
echo "done: run 'niyam scan $out'" >&2
