#!/bin/sh
# HomeShield Clean Uninstaller for ASUS TUF-AX5400 (Level 3 Full Revert)

set -eu

LAN_IFACE="br0"
echo "[HomeShield TUF-AX5400] Removing iptables anti-bypass rules..."
for proto in udp tcp; do
    iptables -t nat -D PREROUTING -i "$LAN_IFACE" -p "$proto" --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
done

if command -v ip6tables >/dev/null 2>&1; then
    for port in 53 853; do
        for proto in udp tcp; do
            ip6tables -D FORWARD -i "$LAN_IFACE" -p "$proto" --dport "$port" -j REJECT 2>/dev/null || true
        done
    done
fi

echo "[HomeShield TUF-AX5400] Cleaning dnsmasq, cron, RAM, and /jffs/homeshield..."
cru d homeshield_update 2>/dev/null || true
rm -f /jffs/configs/dnsmasq.conf.add /jffs/scripts/dnsmasq.postconf
for hook in firewall-start services-start; do
    HOOK_FILE="/jffs/scripts/$hook"
    if [ -f "$HOOK_FILE" ]; then
        grep -v "# HomeShield" "$HOOK_FILE" > "$HOOK_FILE.tmp" || true
        mv -f "$HOOK_FILE.tmp" "$HOOK_FILE"
        chmod +x "$HOOK_FILE"
    fi
done
rm -rf /tmp/homeshield /jffs/homeshield

if command -v service >/dev/null 2>&1; then
    service restart_dnsmasq
else
    killall -HUP dnsmasq
fi

echo "[HomeShield TUF-AX5400] Uninstalled cleanly. Factory DNS restored."
