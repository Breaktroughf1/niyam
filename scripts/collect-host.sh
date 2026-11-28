#!/usr/bin/env bash
# Copy time-sync and log-retention configuration from this host for Niyam.
# Usage: collect-host.sh <out-dir>
set -euo pipefail
out="${1:?usage: collect-host.sh <out-dir>}/host-$(hostname)"
mkdir -p "$out"
for f in /etc/chrony.conf /etc/chrony/chrony.conf /etc/ntp.conf /etc/systemd/timesyncd.conf \
         /etc/systemd/journald.conf /etc/logrotate.conf; do
  [ -f "$f" ] && mkdir -p "$out$(dirname "$f")" && cp "$f" "$out$f"
done
[ -d /etc/logrotate.d ] && mkdir -p "$out/etc" && cp -r /etc/logrotate.d "$out/etc/"
echo "done: run 'niyam scan $out'" >&2
