#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <pcap-or-pcapng-file>" >&2
  exit 2
fi

capture=$1
if [[ ! -f "$capture" ]]; then
  echo "Capture file not found: $capture" >&2
  exit 2
fi

if ! command -v suricata >/dev/null 2>&1; then
  echo "Suricata is not installed. See docs/architecture/soc-deployment.md." >&2
  exit 127
fi

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
output_dir="$repo_root/infrastructure/soc/output/suricata"
mkdir -p "$output_dir"

suricata -c /etc/suricata/suricata.yaml -r "$capture" -l "$output_dir"
echo "Suricata output written to $output_dir"
