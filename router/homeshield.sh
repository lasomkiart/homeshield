#!/bin/sh
# HomeShield POSIX Shell Fallback Engine (Level 2 Engine — BusyBox/Linux compatible)
# Commands: sync | toggle | status | enforce-iptables | flush-iptables

set -eu

STATE_DIR="${HOMESHIELD_STATE_DIR:-/var/tmp/homeshield}"
ACTIVE_HOSTS="${HOMESHIELD_HOSTS:-/var/tmp/hosts}"
FEED_URL="${HOMESHIELD_URL:-https://example.github.io/homeshield/hosts.txt}"
LAN_IFACE="${HOMESHIELD_LAN_IFACE:-br0}"

PAUSED_FLAG="$STATE_DIR/homeshield.paused"
HASH_FILE="$STATE_DIR/hosts.sha256"
COUNT_FILE="$STATE_DIR/hosts.count"
TMP_HOSTS="$STATE_DIR/hosts.staging.tmp"

mkdir -p "$STATE_DIR"

reload_dnsmasq() {
    if command -v killall >/dev/null 2>&1; then
        killall -HUP dnsmasq 2>/dev/null || true
    fi
}

enforce_iptables() {
    if command -v iptables >/dev/null 2>&1; then
        for proto in udp tcp; do
            iptables -t nat -C PREROUTING -i "$LAN_IFACE" -p "$proto" --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || \
                iptables -t nat -A PREROUTING -i "$LAN_IFACE" -p "$proto" --dport 53 -j REDIRECT --to-ports 53
        done
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        for port in 53 853; do
            for proto in udp tcp; do
                ip6tables -C FORWARD -i "$LAN_IFACE" -p "$proto" --dport "$port" -j REJECT 2>/dev/null || \
                    ip6tables -I FORWARD -i "$LAN_IFACE" -p "$proto" --dport "$port" -j REJECT
            done
        done
    fi
}

flush_iptables() {
    if command -v iptables >/dev/null 2>&1; then
        for proto in udp tcp; do
            iptables -t nat -D PREROUTING -i "$LAN_IFACE" -p "$proto" --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
        done
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        for port in 53 853; do
            for proto in udp tcp; do
                ip6tables -D FORWARD -i "$LAN_IFACE" -p "$proto" --dport "$port" -j REJECT 2>/dev/null || true
            done
        done
    fi
}

do_sync() {
    # NTP Desync Guard (require year >= 2024)
    YEAR=$(date +%Y 2>/dev/null || echo 1970)
    if [ "$YEAR" -lt 2024 ]; then
        echo "[homeshield.sh] NTP desync (year=$YEAR); skipping sync"
        return 0
    fi

    if [ -f "$PAUSED_FLAG" ]; then
        echo "[homeshield.sh] PAUSED; skipping sync"
        return 0
    fi

    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --max-time 30 "$FEED_URL" -o "$TMP_HOSTS"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -O "$TMP_HOSTS" "$FEED_URL"
    else
        echo "[homeshield.sh] ERROR: neither curl nor wget found" >&2
        return 1
    fi

    COUNT=$(grep -c '^0\.0\.0\.0 ' "$TMP_HOSTS" || true)
    if [ "$COUNT" -eq 0 ]; then
        rm -f "$TMP_HOSTS"
        echo "[homeshield.sh] Fail-Closed: downloaded list has 0 domains" >&2
        return 1
    fi

    NEW_HASH=$(sha256sum "$TMP_HOSTS" 2>/dev/null | awk '{print $1}' || cksum "$TMP_HOSTS" | awk '{print $1}')
    OLD_HASH=$(cat "$HASH_FILE" 2>/dev/null || echo "")

    if [ "$NEW_HASH" = "$OLD_HASH" ] && [ -f "$ACTIVE_HOSTS" ]; then
        rm -f "$TMP_HOSTS"
        echo "[homeshield.sh] UNCHANGED ($NEW_HASH); zero flash write"
        return 0
    fi

    mv -f "$TMP_HOSTS" "$ACTIVE_HOSTS"
    echo "$NEW_HASH" > "$HASH_FILE"
    echo "$COUNT" > "$COUNT_FILE"
    enforce_iptables
    reload_dnsmasq
    echo "[homeshield.sh] UPDATED: $COUNT domains active"
}

do_toggle() {
    if [ -f "$PAUSED_FLAG" ]; then
        rm -f "$PAUSED_FLAG"
        do_sync
        echo "STATUS: ACTIVE"
    else
        touch "$PAUSED_FLAG"
        printf "127.0.0.1 localhost\n::1 localhost\n" > "$ACTIVE_HOSTS"
        reload_dnsmasq
        echo "STATUS: PAUSED"
    fi
}

do_status() {
    if [ -f "$PAUSED_FLAG" ]; then
        echo "STATUS: PAUSED"
    else
        echo "STATUS: ACTIVE"
    fi
    COUNT=$(cat "$COUNT_FILE" 2>/dev/null || echo 0)
    echo "BLOCKED_DOMAINS: $COUNT"
}

case "${1:-status}" in
    sync) do_sync ;;
    toggle) do_toggle ;;
    status) do_status ;;
    enforce-iptables) enforce_iptables ;;
    flush-iptables) flush_iptables ;;
    *)
        echo "Usage: $0 {sync|toggle|status|enforce-iptables|flush-iptables}" >&2
        exit 1
        ;;
esac
