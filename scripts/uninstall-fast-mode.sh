#!/bin/bash
# Undo install-fast-mode.sh: remove the LaunchDaemon and return /dev/bpf* to root-only.
# The access_bpf group is left in place (Wireshark uses the same one).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
LABEL=com.local.netscan.bpf
PLIST="/Library/LaunchDaemons/$LABEL.plist"
launchctl bootout system "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
rm -rf "/Library/Application Support/NetScanner"
if [[ -e /Library/LaunchDaemons/org.wireshark.ChmodBPF.plist ]]; then
  echo "Wireshark's ChmodBPF is installed — leaving /dev/bpf* permissions to it"
else
  chgrp wheel /dev/bpf* && chmod g-rw /dev/bpf*
fi
echo "fast mode disabled"
