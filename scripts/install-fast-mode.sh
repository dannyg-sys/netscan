#!/bin/bash
# One-time setup so NetScanner / netscan can use BPF (raw Ethernet: ARP sweep + stateless SYN scan)
# without sudo. Creates group access_bpf (same convention as Wireshark), adds the user, and installs
# a boot-time LaunchDaemon that pre-creates /dev/bpf* and opens them to that group — macOS recreates
# the devices root-only at every boot.
#
#   sudo ./install-fast-mode.sh <user>
#
# Trade-off: any program running as that user can then capture / inject packets on every interface.
# Undo with uninstall-fast-mode.sh.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME="${1:-${SUDO_USER:-}}"
[[ -n "$USER_NAME" && "$USER_NAME" != root ]] || { echo "usage: sudo $0 <user>" >&2; exit 1; }
id "$USER_NAME" >/dev/null

GROUP=access_bpf
LABEL=com.local.netscan.bpf
SUPPORT="/Library/Application Support/NetScanner"
PLIST="/Library/LaunchDaemons/$LABEL.plist"

if ! dscl . -read "/Groups/$GROUP" >/dev/null 2>&1; then
  dseditgroup -o create -r "BPF device access" "$GROUP"
fi
dseditgroup -o edit -a "$USER_NAME" -t user "$GROUP"

mkdir -p "$SUPPORT"
cat > "$SUPPORT/bpf-access.sh" <<'EOF'
#!/bin/bash
# Opening the highest /dev/bpfN makes the kernel create the next one; walk up to the limit,
# then hand the devices to group access_bpf.
max=$(sysctl -n debug.bpf_maxdevices 2>/dev/null || echo 64)
[ "$max" -gt 128 ] && max=128
i=0
while [ "$i" -lt "$max" ]; do
  [ -e "/dev/bpf$i" ] && { : < "/dev/bpf$i"; } 2>/dev/null
  i=$((i + 1))
done
chgrp access_bpf /dev/bpf*
chmod g+rw /dev/bpf*
EOF
chmod 755 "$SUPPORT/bpf-access.sh"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>/bin/bash</string><string>$SUPPORT/bpf-access.sh</string></array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"
chmod 644 "$PLIST"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"
/bin/bash "$SUPPORT/bpf-access.sh"

echo "fast mode enabled for $USER_NAME (group $GROUP, LaunchDaemon $LABEL)"
ls -l /dev/bpf0
