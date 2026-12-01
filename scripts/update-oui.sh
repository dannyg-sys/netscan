#!/usr/bin/env bash
# Build Resources/oui.tsv ("AABBCC<TAB>Vendor") from the IEEE MA-L registry.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p Resources
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL -A "Mozilla/5.0 (Macintosh) netscan-oui-update" -o "$tmp" https://standards-oui.ieee.org/oui/oui.csv
# CSV: Registry,Assignment,Organization Name,Organization Address  (names may be quoted, contain commas)
python3 - "$tmp" > Resources/oui.tsv <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8", errors="replace") as f:
    r = csv.reader(f)
    next(r, None)
    rows = {}
    for row in r:
        if len(row) >= 3 and len(row[1]) == 6:
            rows[row[1].upper()] = " ".join(row[2].split())
for k in sorted(rows):
    print(f"{k}\t{rows[k]}")
PY
echo "Resources/oui.tsv: $(wc -l < Resources/oui.tsv | tr -d ' ') vendors"
