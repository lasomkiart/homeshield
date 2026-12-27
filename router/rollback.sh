#!/bin/sh
# HomeShield Emergency Rollback & Clean Uninstall Script (Levels 1 - 3)
# Usage:
#   sh rollback.sh level1   # Instant soft-pause (< 100 ms)
#   sh rollback.sh level2   # Switch from Rust daemon to POSIX shell fallback
#   sh rollback.sh level3   # Complete uninstall & restore factory hosts/iptables

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
STATE_DIR="${HOMESHIELD_STATE_DIR:-/var/tmp/homeshield}"
ACTIVE_HOSTS="${HOMESHIELD_HOSTS:-/var/tmp/hosts}"

case "${1:-level1}" in
    level1)
        echo "[rollback] Level 1: Soft-Pause (pass-through DNS)"
        mkdir -p "$STATE_DIR"
        touch "$STATE_DIR/homeshield.paused"
        printf "127.0.0.1 localhost\n::1 localhost\n" > "$ACTIVE_HOSTS"
        killall -HUP dnsmasq 2>/dev/null || true
        echo "[rollback] PAUSED."
        ;;
    level2)
        echo "[rollback] Level 2: Switching from Rust daemon to POSIX shell engine"
        killall homeshield-daemon 2>/dev/null || true
        rm -f "$STATE_DIR/homeshield.paused"
        "$SCRIPT_DIR/homeshield.sh" sync
        echo "[rollback] Shell engine active."
        ;;
    level3)
        echo "[rollback] Level 3: Full Gateway Revert (factory state)"
        killall homeshield-daemon watchdog.sh homeshield.sh 2>/dev/null || true
        "$SCRIPT_DIR/homeshield.sh" flush-iptables 2>/dev/null || true
        printf "127.0.0.1 localhost\n::1 localhost\n" > "$ACTIVE_HOSTS"
        killall -HUP dnsmasq 2>/dev/null || true
        rm -rf "$STATE_DIR" /userconfig/homeshield-* /userconfig/watchdog.sh 2>/dev/null || true
        echo "[rollback] Factory state restored."
        ;;
    *)
        echo "Usage: $0 {level1|level2|level3}" >&2
        exit 1
        ;;
esac
