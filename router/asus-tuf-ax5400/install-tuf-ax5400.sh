#!/bin/sh
# HomeShield Installer for ASUS TUF-AX5400 (Asuswrt-Merlin / GNUton)
# Stores compressed hosts.txt.gz (~4.3 MB) in /jffs/homeshield/
# and extracts to /tmp/homeshield/hosts.txt (RAM/tmpfs) for dnsmasq.

set -eu

HS_DIR="/jffs/homeshield"
RAM_DIR="/tmp/homeshield"
HOSTS_GZ="$HS_DIR/hosts.txt.gz"
RAM_HOSTS="$RAM_DIR/hosts.txt"
COUNT_FILE="$HS_DIR/hosts.count"
FEED_URL_FILE="$HS_DIR/feed.url"
FEED_URL="${1:-}"

echo "[HomeShield TUF-AX5400] Initializing..."
mkdir -p "$HS_DIR" "$RAM_DIR" /jffs/configs /jffs/scripts

if [ ! -s "$HOSTS_GZ" ]; then
    echo "[HomeShield] ERROR: $HOSTS_GZ not found." >&2
    exit 1
fi

# 1. Create RAM-extraction script (runs now, on boot, and before dnsmasq starts)
cat <<'EOF' > "$HS_DIR/start.sh"
#!/bin/sh
HS_DIR="/jffs/homeshield"
RAM_DIR="/tmp/homeshield"
HOSTS_GZ="$HS_DIR/hosts.txt.gz"
RAM_HOSTS="$RAM_DIR/hosts.txt"
PAUSED_FLAG="$HS_DIR/homeshield.paused"
COUNT_FILE="$HS_DIR/hosts.count"

mkdir -p "$RAM_DIR"
if [ -f "$PAUSED_FLAG" ]; then
    printf "127.0.0.1 localhost\n::1 localhost\n" > "$RAM_HOSTS"
elif [ -s "$HOSTS_GZ" ]; then
    gzip -dc "$HOSTS_GZ" > "$RAM_HOSTS.tmp" && mv -f "$RAM_HOSTS.tmp" "$RAM_HOSTS"
    grep -c '^0\.0\.0\.0 ' "$RAM_HOSTS" > "$COUNT_FILE" 2>/dev/null || true
fi
chmod 644 "$RAM_HOSTS"
"$HS_DIR/firewall-rules.sh"
EOF
chmod +x "$HS_DIR/start.sh"

# 2. Create firewall anti-bypass script (IPv4 redirect port 53 + IPv6 reject 53/853)
cat <<'EOF' > "$HS_DIR/firewall-rules.sh"
#!/bin/sh
LAN_IFACE="br0"
PAUSED_FLAG="/jffs/homeshield/homeshield.paused"
[ -f "$PAUSED_FLAG" ] && exit 0

for proto in udp tcp; do
    iptables -t nat -C PREROUTING -i "$LAN_IFACE" -p "$proto" --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || \
        iptables -t nat -A PREROUTING -i "$LAN_IFACE" -p "$proto" --dport 53 -j REDIRECT --to-ports 53
done

if command -v ip6tables >/dev/null 2>&1; then
    for port in 53 853; do
        for proto in udp tcp; do
            ip6tables -C FORWARD -i "$LAN_IFACE" -p "$proto" --dport "$port" -j REJECT 2>/dev/null || \
                ip6tables -I FORWARD -i "$LAN_IFACE" -p "$proto" --dport "$port" -j REJECT
        done
    done
fi
EOF
chmod +x "$HS_DIR/firewall-rules.sh"

# 3. Create toggle script (ACTIVE <-> PAUSED)
cat <<'EOF' > "$HS_DIR/toggle.sh"
#!/bin/sh
HS_DIR="/jffs/homeshield"
PAUSED_FLAG="$HS_DIR/homeshield.paused"

if [ -f "$PAUSED_FLAG" ]; then
    rm -f "$PAUSED_FLAG"
    "$HS_DIR/start.sh"
    killall -HUP dnsmasq 2>/dev/null || service restart_dnsmasq
    echo "STATUS: ACTIVE"
else
    touch "$PAUSED_FLAG"
    "$HS_DIR/start.sh"
    killall -HUP dnsmasq 2>/dev/null || service restart_dnsmasq
    echo "STATUS: PAUSED"
fi
EOF
chmod +x "$HS_DIR/toggle.sh"

# 4. Configure dnsmasq via Merlin /jffs/configs/dnsmasq.conf.add + /jffs/scripts/dnsmasq.postconf
cat <<'EOF' > /jffs/configs/dnsmasq.conf.add
# HomeShield DNS Sinkhole (RAM-backed)
addn-hosts=/tmp/homeshield/hosts.txt
EOF

cat <<'EOF' > /jffs/scripts/dnsmasq.postconf
#!/bin/sh
/jffs/homeshield/start.sh
EOF
chmod +x /jffs/scripts/dnsmasq.postconf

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
TMP_GZ="/tmp/homeshield_update.txt.gz"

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

# Zero-Flash-Wear: skip writing to /jffs if SHA-256 is unchanged
NEW_HASH=$(sha256sum "$TMP_GZ" | awk '{print $1}')
OLD_HASH=$(sha256sum "$HOSTS_GZ" 2>/dev/null | awk '{print $1}' || echo "")
if [ "$NEW_HASH" = "$OLD_HASH" ]; then
    rm -f "$TMP_GZ"
    exit 0
fi

mv -f "$TMP_GZ" "$HOSTS_GZ"
"$HS_DIR/start.sh"
killall -HUP dnsmasq 2>/dev/null || service restart_dnsmasq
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
if ! grep -q "homeshield/start.sh" /jffs/scripts/services-start; then
    echo "/jffs/homeshield/start.sh # HomeShield" >> /jffs/scripts/services-start
fi
if ! grep -q "homeshield_update" /jffs/scripts/services-start; then
    echo 'cru a homeshield_update "15 6 * * * /jffs/homeshield/auto-update.sh" # HomeShield' >> /jffs/scripts/services-start
fi

cru a homeshield_update "15 6 * * * /jffs/homeshield/auto-update.sh" 2>/dev/null || true

"$HS_DIR/start.sh"
service restart_dnsmasq

COUNT=$(cat "$COUNT_FILE" 2>/dev/null || echo 0)
echo "[HomeShield TUF-AX5400] ACTIVE! ($COUNT domains loaded in RAM)"
