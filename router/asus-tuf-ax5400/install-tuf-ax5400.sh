#!/bin/sh
# HomeShield Installer for ASUS TUF-AX5400 (Asuswrt-Merlin / GNUton)
# Uses /jffs/homeshield/blocklist.dat (avoids ASUS/TrendMicro deleting files named hosts.txt)
# and clean `service restart_dnsmasq` reloads to prevent SIGHUP CPU hangs.

set -eu

HS_DIR="/jffs/homeshield"
HOSTS_GZ="$HS_DIR/hosts.txt.gz"
BLOCKLIST="$HS_DIR/blocklist.dat"
COUNT_FILE="$HS_DIR/hosts.count"
FEED_URL_FILE="$HS_DIR/feed.url"
FEED_URL="${1:-}"

echo "[HomeShield TUF-AX5400] Initializing..."
mkdir -p "$HS_DIR" /jffs/configs /jffs/scripts

if [ ! -s "$HOSTS_GZ" ]; then
    echo "[HomeShield] ERROR: $HOSTS_GZ not found." >&2
    exit 1
fi

# 1. Create blocklist materializer script
cat <<'EOF' > "$HS_DIR/start.sh"
#!/bin/sh
HS_DIR="/jffs/homeshield"
HOSTS_GZ="$HS_DIR/hosts.txt.gz"
BLOCKLIST="$HS_DIR/blocklist.dat"
PAUSED_FLAG="$HS_DIR/homeshield.paused"
COUNT_FILE="$HS_DIR/hosts.count"

if [ -f "$PAUSED_FLAG" ]; then
    printf "127.0.0.1 localhost\n::1 localhost\n" > "$BLOCKLIST"
elif [ -s "$HOSTS_GZ" ]; then
    gzip -dc "$HOSTS_GZ" > "$BLOCKLIST.tmp" && mv -f "$BLOCKLIST.tmp" "$BLOCKLIST"
    grep -c '^0\.0\.0\.0 ' "$BLOCKLIST" > "$COUNT_FILE" 2>/dev/null || true
fi
chmod 644 "$BLOCKLIST"
"$HS_DIR/firewall-rules.sh"
EOF
chmod +x "$HS_DIR/start.sh"

# 2. Create firewall anti-bypass script (IPv4 redirect port 53 -> router dnsmasq)
cat <<'EOF' > "$HS_DIR/firewall-rules.sh"
#!/bin/sh
LAN_IFACE="br0"
PAUSED_FLAG="/jffs/homeshield/homeshield.paused"
[ -f "$PAUSED_FLAG" ] && exit 0

for proto in udp tcp; do
    iptables -t nat -C PREROUTING -i "$LAN_IFACE" -p "$proto" --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || \
        iptables -t nat -A PREROUTING -i "$LAN_IFACE" -p "$proto" --dport 53 -j REDIRECT --to-ports 53
done
EOF
chmod +x "$HS_DIR/firewall-rules.sh"

# 3. Create toggle script (ACTIVE <-> PAUSED) using clean service restart_dnsmasq
cat <<'EOF' > "$HS_DIR/toggle.sh"
#!/bin/sh
HS_DIR="/jffs/homeshield"
PAUSED_FLAG="$HS_DIR/homeshield.paused"

if [ -f "$PAUSED_FLAG" ]; then
    rm -f "$PAUSED_FLAG"
    "$HS_DIR/start.sh"
    service restart_dnsmasq
    echo "STATUS: ACTIVE"
else
    touch "$PAUSED_FLAG"
    "$HS_DIR/start.sh"
    service restart_dnsmasq
    echo "STATUS: PAUSED"
fi
EOF
chmod +x "$HS_DIR/toggle.sh"

# 4. Configure dnsmasq via Merlin /jffs/configs/dnsmasq.conf.add
cat <<'EOF' > /jffs/configs/dnsmasq.conf.add
# HomeShield DNS Sinkhole (Persistent JFFS)
addn-hosts=/jffs/homeshield/blocklist.dat
EOF
rm -f /jffs/scripts/dnsmasq.postconf

# 5. Create daily auto-update script (06:15 AM via cru) with Fail-Closed & Zero-Flash-Wear
if [ -n "$FEED_URL" ]; then
    echo "$FEED_URL" > "$FEED_URL_FILE"
fi

cat <<'EOF' > "$HS_DIR/auto-update.sh"
#!/bin/sh
HS_DIR="/jffs/homeshield"
HOSTS_GZ="$HS_DIR/hosts.txt.gz"
FEED_URL_FILE="$HS_DIR/feed.url"
PAUSED_FLAG="$HS_DIR/homeshield.paused"
TMP_GZ="/tmp/homeshield_update.gz"

[ -f "$PAUSED_FLAG" ] && exit 0
[ ! -s "$FEED_URL_FILE" ] && exit 0
FEED_URL=$(cat "$FEED_URL_FILE")

# NTP Desync Guard
YEAR=$(date +%Y 2>/dev/null || echo 1970)
[ "$YEAR" -lt 2024 ] && exit 0

if ! curl -fsSL --max-time 60 "$FEED_URL" -o "$TMP_GZ"; then
    rm -f "$TMP_GZ"
    exit 1
fi

# Verify valid gzip and minimum domain count (Fail-Closed)
if ! gzip -t "$TMP_GZ" 2>/dev/null; then
    rm -f "$TMP_GZ"
    exit 1
fi
NEW_COUNT=$(gzip -dc "$TMP_GZ" | grep -c '^0\.0\.0\.0 ' || echo 0)
if [ "$NEW_COUNT" -lt 10000 ]; then
    rm -f "$TMP_GZ"
    exit 1
fi

# Zero-Flash-Wear: skip writing to /jffs if downloaded file is identical
if [ -s "$HOSTS_GZ" ] && cmp -s "$TMP_GZ" "$HOSTS_GZ" 2>/dev/null; then
    rm -f "$TMP_GZ"
    exit 0
fi

mv -f "$TMP_GZ" "$HOSTS_GZ"
"$HS_DIR/start.sh"
service restart_dnsmasq
EOF
chmod +x "$HS_DIR/auto-update.sh"

# 6. Hook into /jffs/scripts/firewall-start & services-start
for hook in firewall-start services-start; do
    HOOK_FILE="/jffs/scripts/$hook"
    if [ ! -f "$HOOK_FILE" ]; then
        printf "#!/bin/sh\n" > "$HOOK_FILE"
    fi
    chmod +x "$HOOK_FILE"
done

if ! grep -q "homeshield/firewall-rules.sh" /jffs/scripts/firewall-start; then
    echo "/jffs/homeshield/firewall-rules.sh # HomeShield" >> /jffs/scripts/firewall-start
fi
if ! grep -q "homeshield_update" /jffs/scripts/services-start; then
    echo 'cru a homeshield_update "15 6 * * * /jffs/homeshield/auto-update.sh" # HomeShield' >> /jffs/scripts/services-start
fi

cru a homeshield_update "15 6 * * * /jffs/homeshield/auto-update.sh" 2>/dev/null || true

"$HS_DIR/start.sh"
service restart_dnsmasq

COUNT=$(cat "$COUNT_FILE" 2>/dev/null || echo 0)
echo "[HomeShield TUF-AX5400] ACTIVE! ($COUNT domains persistent in /jffs/homeshield/blocklist.dat)"
