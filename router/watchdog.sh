#!/bin/sh
# HomeShield 5-Second Auto-Recovery Watchdog
# Ensures iptables rules and daemon/shell engine recover after router WAN/firewall reset.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DAEMON_BIN="${HOMESHIELD_DAEMON_BIN:-/userconfig/homeshield-daemon}"
CHECK_INTERVAL="${HOMESHIELD_WATCHDOG_INTERVAL:-5}"

echo "[watchdog] started (interval=${CHECK_INTERVAL}s)"

while true; do
    if [ ! -f "${HOMESHIELD_STATE_DIR:-/var/tmp/homeshield}/homeshield.paused" ]; then
        "$SCRIPT_DIR/homeshield.sh" enforce-iptables >/dev/null 2>&1 || true

        if [ -x "$DAEMON_BIN" ]; then
            if ! pidof homeshield-daemon >/dev/null 2>&1; then
                echo "[watchdog] restarting homeshield-daemon..."
                "$DAEMON_BIN" --url "${HOMESHIELD_URL:-https://example.github.io/homeshield/hosts.txt}" &
            fi
        fi
    fi
    sleep "$CHECK_INTERVAL"
done
