#!/usr/bin/env bash
# Read-only Azure evidence collection for Niyam (needs Reader on the subscription).
# Usage: collect-azure.sh <out-dir>
set -euo pipefail
out="${1:?usage: collect-azure.sh <out-dir>}"
mkdir -p "$out/azure"
az monitor log-analytics workspace list --output json > "$out/azure/log-analytics-workspaces.json"
echo "done: run 'niyam scan $out'" >&2
