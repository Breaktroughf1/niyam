# Niyam

[![ci](https://github.com/Breaktroughf1/niyam/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Breaktroughf1/niyam/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Breaktroughf1/niyam/badge)](https://scorecard.dev/viewer/?uri=github.com/Breaktroughf1/niyam)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Audit-ready, every day.** Niyam is a free, offline evidence scanner that tells Indian companies, control by control, where their cloud, servers and repositories stand against the **CERT-In Directions (28 April 2022)** and **SEBI's Cybersecurity and Cyber Resilience Framework (CSCRF)**. It then produces the evidence pack auditors ask for.

```text
$ niyam scan evidence/
Niyam: Acme Payments Pvt Ltd, 19 evidence files examined, log retention target 180 days

CERT-In Directions under section 70B(6) of the IT Act, 2000 (28 April 2022)
  2 not met, 2 partially met, 1 met

  [Partially met] CERTIN-01 Clock synchronisation
      WARN NY-NTP-001 host/etc/chrony.conf: time servers 169.254.169.123 are not NIC/NPL ...
  [Not met] CERTIN-04 Logs of all ICT systems for 180 days
      FAIL NY-LOG-001 cloudwatch-log-group: aws_cloudwatch_log_group.app (/ecs/payments-api): retains logs for 30 days; target is 180 days (terraform/plan.json)
      FAIL NY-LOG-006 logrotate: global defaults: retains logs for 28 days; target is 180 days (host/etc/logrotate.conf)
      ...
  [Not met] CERTIN-05 Logs within Indian jurisdiction
      FAIL NY-LOG-002 cloudwatch-log-group: /aws/lambda/marketing: stored in us-east-1, outside India
```

See the full generated [sample evidence pack](docs/sample-evidence-pack.md).

## Why

The most common CERT-In findings are mundane, and they are everywhere:
- 30-day log groups, and Azure and GCP default retention;
- logrotate's distribution default of four weeks;
- logs in `us-east-1`;
- servers syncing to Amazon or Google time instead of NIC/NPL;
- incident plans that never mention the 6-hour rule.

Commercial SIEMs and consultancies check these for a fee. Niyam checks them from the files you already have.

## Principles

- **Offline and credential-free.** Niyam reads files. Cloud evidence comes from Terraform JSON or read-only CLI exports made by the bundled [collector scripts](scripts/), so Niyam never holds cloud credentials.
- **No evidence ≠ compliant.** A control without evidence is reported as *Not assessed*.
- **Traceable.** Every finding names the file (and line) it came from, and the evidence pack lists every file examined.
- **Honest about the law.** Niyam encodes engineering checks, not legal opinions. Regulation references default to "to be confirmed" until your compliance team supplies them (`--references`).

## Install

| Channel | Command |
|---|---|
| Homebrew | `brew install breaktroughf1/tap/niyam` |
| npm | `npx @breaktroughf1/niyam scan evidence/` |
| PyPI | `uvx --from niyam-cli niyam scan evidence/` or `pipx install niyam-cli` |
| Go | `go install github.com/Breaktroughf1/niyam/cmd/niyam@latest` |
| Container | `docker run --rm -v "$PWD:/src:ro" ghcr.io/breaktroughf1/niyam version` |
| Binaries | [GitHub releases](https://github.com/Breaktroughf1/niyam/releases) |

The npm and PyPI packages contain no binary: on first run they download the release archive for your platform and refuse it unless its SHA-256 matches the value pinned from the release's Sigstore-verified `checksums.txt`.

It is a single static binary with no dependencies. Releases are signed with cosign and come with SLSA provenance.

## Use

Create and fill in your profile (point of contact, critical systems, CSCRF category):

```bash
niyam init
```

Collect evidence, read-only:

```bash
scripts/collect-aws.sh evidence ap-south-1 ap-south-2 us-east-1
```

```bash
scripts/collect-azure.sh evidence
```

```bash
scripts/collect-gcp.sh evidence my-project
```

```bash
scripts/collect-host.sh evidence      # on each server, or via your config management
```

```bash
terraform show -json plan.out > evidence/terraform-plan.json
```

Add policy documents and SBOMs, then scan:

```bash
cp -r docs/security sbom/ evidence/
```

```bash
niyam scan evidence/
```

```bash
niyam scan evidence/ --format markdown --references references.json --output evidence-pack.md
```

```bash
niyam scan evidence/ --format sarif --output niyam.sarif       # GitHub code scanning
```

When an incident happens, start the 6-hour clock:

```bash
niyam incident new --category 14 --detected 2026-11-27T09:00:00+05:30 --summary "UPI API abuse"
```

`--fail-on not-met` (the default) exits 1 when any control is not met; `partial` is stricter; `none` only reports.

## What it reads

| Evidence | Detected from | Used for |
|---|---|---|
| Terraform plan/state JSON | `format_version` + `planned_values`/`values` | CloudWatch log groups, CloudTrail, VPC flow logs, S3 log-bucket lifecycle, Azure Log Analytics, GCP log buckets (retention, region) |
| `aws logs describe-log-groups`, `aws cloudtrail describe-trails`, `aws ec2 describe-flow-logs` | JSON shape | Retention, region (from ARN), multi-region trail with validation, flow logs |
| `az monitor log-analytics workspace list` | JSON shape | Retention, location |
| `gcloud logging buckets list` | JSON shape | Retention, location |
| `chrony.conf`, `ntp.conf`, `timesyncd.conf` | file name | NIC/NPL time sources |
| `journald.conf`, `logrotate.conf`, `logrotate.d/*` | file name | Host log retention (with inherited defaults) |
| Loki config, Elasticsearch ILM policies | content | Log platform retention |
| `security.txt` | file name | Published security contact (RFC 9116) |
| Incident response plans (`*incident*.md`, etc.) | name or heading | CERT-In, the 6-hour deadline, `incident@cert-in.org.in` |
| CycloneDX / SPDX JSON SBOMs | `bomFormat` / `spdxVersion` | Presence for critical systems, completeness (versions, purls, timestamp, spec version) |

## Controls

`niyam checks` lists all 13 checks. They roll up into:

- **CERT-In:**
  - clock synchronisation;
  - 6-hour incident reporting;
  - point of contact;
  - 180-day logs of all ICT systems;
  - logs within Indian jurisdiction.
- **SEBI CSCRF** (enabled when `sebiCscrf.category` is set in the profile):
  - SBOMs for critical systems;
  - logging and retention, using `sebiCscrf.logRetentionDays` if your category requires more than 180 days;
  - log location;
  - incident reporting;
  - time synchronisation;
  - governance and contacts.

Approved time sources default to `samay1.nic.in`, `samay2.nic.in`, `time.nplindia.org` and `time.nplindia.in`. Confirm the current host names with NIC/NPL and extend the list with `approvedTimeSources`. Servers that aren't on the list get a warning, not a failure, because CERT-In permits sources traceable to NIC/NPL.

## Scheduled evidence

```yaml
on:
  schedule: [{cron: "37 2 * * 1"}]   # weekly
jobs:
  niyam:
    runs-on: ubuntu-latest
    permissions: {contents: read, id-token: write}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: {persist-credentials: false}
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: {repository: Breaktroughf1/niyam, ref: v0.1.0, path: .niyam, persist-credentials: false}   # pin to the release commit SHA
      - uses: aws-actions/configure-aws-credentials@45666896f5d8e0f10ae255413f3a4cdd03bdc8f5 # v6.3.1, read-only role
        with: {role-to-assume: "arn:aws:iam::<acct>:role/niyam-readonly", aws-region: ap-south-1}
      - run: .niyam/scripts/collect-aws.sh evidence ap-south-1 ap-south-2
      - run: go run github.com/Breaktroughf1/niyam/cmd/niyam@v0.1.0 scan evidence docs sbom --format markdown --output evidence-pack.md --fail-on none
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with: {name: evidence-pack, path: evidence-pack.md}
```

## Limitations

- Kubernetes, CloudFormation and other YAML infrastructure are not parsed yet. Export JSON (`kubectl get -o json`, `terraform show -json`).
- On-premises SIEMs other than Loki and Elasticsearch need manual evidence.
- Region checks only cover where logs are *stored* in the scanned exports; replicas and backups elsewhere are not detected.
- The CERT-In Annexure I categories used by `niyam incident` were transcribed from the Directions; check them against the official text.

## Verifying a release

```bash
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/Breaktroughf1/niyam/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
```

```bash
sha256sum --ignore-missing -c checksums.txt
```

```bash
gh attestation verify niyam_X.Y.Z_linux_amd64.tar.gz --repo Breaktroughf1/niyam
```

## License

Apache-2.0
