#!/usr/bin/env bash
# Read-only AWS evidence collection for Niyam.
# Needs: aws CLI v2 and credentials allowed to call logs:DescribeLogGroups,
# cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus, ec2:DescribeFlowLogs
# (the AWS-managed SecurityAudit or ReadOnlyAccess policy covers these).
# Usage: collect-aws.sh <out-dir> [region ...]   (default: ap-south-1 ap-south-2 us-east-1)
set -euo pipefail
out="${1:?usage: collect-aws.sh <out-dir> [region ...]}"; shift || true
regions=("${@:-ap-south-1 ap-south-2 us-east-1}")
read -r -a regions <<< "${regions[*]}"
mkdir -p "$out/aws"
for r in "${regions[@]}"; do
  mkdir -p "$out/aws/$r"
  echo "collecting $r" >&2
  aws logs describe-log-groups --region "$r" --output json > "$out/aws/$r/logs-describe-log-groups.json"
  aws ec2 describe-flow-logs --region "$r" --output json > "$out/aws/$r/ec2-describe-flow-logs.json"
done
# Trails are global; merge IsLogging from get-trail-status into each trail.
aws cloudtrail describe-trails --region "${regions[0]}" --output json > "$out/aws/trails.raw.json"
python3 - "$out/aws/trails.raw.json" "${regions[0]}" > "$out/aws/cloudtrail-describe-trails.json" <<'PY'
import json, subprocess, sys
doc = json.load(open(sys.argv[1]))
for t in doc.get("trailList", []):
    st = json.loads(subprocess.check_output(["aws", "cloudtrail", "get-trail-status", "--name", t["TrailARN"],
                                             "--region", t.get("HomeRegion", sys.argv[2]), "--output", "json"]))
    t["IsLogging"] = st.get("IsLogging", False)
print(json.dumps(doc, indent=2))
PY
rm "$out/aws/trails.raw.json"
echo "done: run 'niyam scan $out'" >&2
