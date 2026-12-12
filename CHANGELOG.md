# Changelog

## Unreleased

### Changed
- The npm package is published as `@breaktroughf1/niyam` under the Breaktroughf1 npm organization (`npx @breaktroughf1/niyam`). The command it installs is still `niyam`; the PyPI, Homebrew, Go and container names are unchanged.

### Security
- Built with Go 1.27.5, which fixes standard-library vulnerabilities in net/http and encoding/json (including GO-2026-7038 and GO-2026-7049) that govulncheck reports as reachable from Go 1.27.4.

## v0.1.0 — 2026-11-28

First release.

### Added
- `niyam scan` reads:
  - Terraform plan/state JSON;
  - AWS (CloudWatch Logs, CloudTrail, VPC flow logs), Azure Log Analytics and GCP Logging exports;
  - chrony/ntpd/timesyncd, journald and logrotate configs (with inherited defaults);
  - Loki and Elasticsearch ILM configs;
  - security.txt, incident response documents, and CycloneDX/SPDX SBOMs.
- 13 checks, rolled up into CERT-In (2022 Directions) and SEBI CSCRF control packs. A separate CSCRF retention target is supported.
- Text, JSON, SARIF 2.1.0 and Markdown evidence-pack output. Regulation references can be overridden, and `SOURCE_DATE_EPOCH` gives reproducible output.
- `niyam incident new` produces a CERT-In worksheet with the 6-hour deadline in IST and the Annexure I categories.
- Read-only collector scripts for AWS, Azure, GCP and hosts.

### Distribution
- Distribution: Homebrew (`breaktroughf1/tap/niyam`), npm (`niyam`), PyPI (`niyam-cli`) and a signed container image (`ghcr.io/breaktroughf1/niyam`). The npm and PyPI packages download the release archive and check it against SHA-256 values pinned from the Sigstore-verified `checksums.txt`.

### Security
- Built with Go 1.27.4; Go 1.24 has standard-library vulnerabilities. CI runs govulncheck, CodeQL and OpenSSF Scorecard.
- Every GitHub Action is pinned to a commit SHA.
- Releases are signed as a Sigstore bundle (`checksums.txt.sigstore.json`) and carry SLSA provenance and SBOMs.
