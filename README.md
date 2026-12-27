# 🛡️ HomeShield (Modular Edition — Modules 1–3)

เกราะป้องกันภัยไซเบอร์ระดับ Edge (DNS Adblock, Anti-Scam, Anti-Gambling & IoT/Smart TV Telemetry Blocker) ออกแบบเป็นสถาปัตยกรรมแยกส่วน (Modular Architecture) พัฒนาด้วย **Rust + POSIX Shell + Python**

## สถาปัตยกรรมระบบ (Modules 1–3)

```mermaid
graph TD
    subgraph M1["Module 1: Threat Intelligence Aggregator (Tier 0)"]
        F["config/feeds.toml (12+ แหล่ง)"] --> AGG["homeshield-aggregator (Rust)"]
        WL["config/whitelist.txt"] --> AGG
        AGG --> OUT["dist/hosts.txt + .fnv1a + .count + meta.json"]
    end

    subgraph M2["Module 2: Router Edge Engine"]
        OUT -->|"Daily Pull + FNV-1a Delta"| DM["homeshield-daemon (Rust)"]
        DM -->|"Atomic Swap + SIGHUP"| DNS["dnsmasq (0.0.0.0 / ::)"]
        DM -->|"Anti-Bypass"| IPT["iptables / ip6tables"]
        SH["router/homeshield.sh + watchdog.sh + rollback.sh"] -.->|"Level 2 Shell Fallback"| DNS
    end

    subgraph M3["Module 3: Management CLI & Local DNS Tester"]
        CLI["homeshield-cli / python/homeshield.py"]
        CLI -->|"status / toggle / whitelist / check"| OUT
        CLI -->|"dns-test (UDP Sinkhole)"| SIM["Local DNS Simulator (127.0.0.1:5353)"]
    end
```

## โครงสร้างโฟลเดอร์

- `config/feeds.toml` — รายการแหล่งบล็อกลิสต์ (โฆษณา, สแกมเมอร์, ไทย/SEA, พนัน, Smart TV/IoT/PC Telemetry, Anti-DoH)
- `config/whitelist.txt` — โดเมนยกเว้น (ธนาคารไทย, ค่ายเน็ต/IPTV, ระบบเช็กเน็ต OS)
- `.github/workflows/update-blocklist.yml` — GitHub Actions รันอัปเดต `hosts.txt` อัตโนมัติทุกวันเวลา 06:00 น. (ไทย)
- `rust/crates/core` — Domain parser หลายรูปแบบ (`hosts`, `domains`, `adblock`), Whitelist matcher, และ FNV-1a 64-bit streaming hasher
- `rust/crates/aggregator` — **Module 1**: ดึงบล็อกลิสต์พร้อมกันหลายเธรด ลบโดเมนซ้ำ กรอง Whitelist และสร้าง `hosts.txt` + sidecars
- `rust/crates/daemon` — **Module 2 (Rust)**: Supervisor ฝั่งเร้าเตอร์พร้อม Zero-Flash-Wear FNV-1a delta, NTP 1970 guard, Fail-Closed และ `iptables` guard
- `router/` — **Module 2 (Shell Fallback)**: `homeshield.sh`, `watchdog.sh`, และ `rollback.sh` (Level 1–3) สำหรับ BusyBox/Linux
- `rust/crates/cli` & `python/homeshield.py` — **Module 3**: CLI จัดการระบบ + Local UDP DNS Sinkhole Simulator สำหรับทดสอบบน Windows/macOS/Linux

## การใช้งานด่วน (Quick Start)

### 1. สร้างบล็อกลิสต์ (Module 1)
```bash
# ดึงข้อมูลจริงจากทุกแหล่งใน config/feeds.toml
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-aggregator

# หรือทดสอบสร้างไฟล์ตัวอย่างแบบออฟไลน์
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-aggregator -- --offline-sample
```

### 2. ตรวจสอบสถานะ / เช็กโดเมน / จัดการ Whitelist (Module 3)
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check doubleclick.net
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check scb.co.th
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle
```

### 3. ทดสอบ Local DNS Sinkhole บนเครื่องตัวเอง (ไม่ต้องรอเร้าเตอร์)
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- dns-test --bind 127.0.0.1:5353
```
จากนั้นเปิดอีกเทอร์มินัลแล้วลองยิง DNS query:
```powershell
nslookup -port=5353 doubleclick.net 127.0.0.1
```

### 4. รันผ่าน Python Wrapper
```bash
python python/homeshield.py build --offline-sample
python python/homeshield.py status
python python/homeshield.py check doubleclick.net
```
