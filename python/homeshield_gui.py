#!/usr/bin/env python3
"""HomeShield Desktop Control Panel (LAN-wide DNS + Auto-Restore Protection).

Zero external dependencies — uses Python standard library + Tkinter.
Features:
  - Runs HomeShield DNS Sinkhole on 0.0.0.0:53 (protects this PC + whole LAN)
  - Auto-configures Windows Firewall (UDP 53, Private profile)
  - Auto-switches active Windows adapter DNS to 127.0.0.1 when ON
  - Auto-restores Windows DNS to DHCP (Automatic) on OFF, window close, or exit
  - Includes an Emergency DNS Restore button in case of unexpected crash
"""

import atexit
import ctypes
import re
import socket
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI_EXE = ROOT / "rust" / "target" / "release" / "homeshield-cli.exe"
AGG_EXE = ROOT / "rust" / "target" / "release" / "homeshield-aggregator.exe"
PAUSED_FLAG = ROOT / "dist" / "homeshield.paused"
HOSTS_FILE = ROOT / "dist" / "hosts.txt"
DNS_BIND = "0.0.0.0:53"
FW_RULE_NAME = "HomeShield-DNS-UDP53"

CREATE_NO_WINDOW = 0x08000000


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> None:
    params = " ".join(f'"{a}"' for a in sys.argv)
    ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        sys.executable,
        params,
        str(ROOT),
        1,
    )


def get_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 53))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_active_interface_name(lan_ip: str) -> str | None:
    """Find the Windows network interface name that owns `lan_ip`."""
    try:
        res = subprocess.run(
            ["netsh", "interface", "ip", "show", "addresses"],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
        )
        current_iface: str | None = None
        for line in res.stdout.splitlines():
            m = re.match(r'^Configuration for interface "(.+)"', line.strip())
            if m:
                current_iface = m.group(1)
                continue
            if current_iface and lan_ip in line:
                return current_iface
    except Exception:
        pass
    return None


def ensure_firewall_rule() -> tuple[bool, str]:
    """Allow inbound UDP 53 on Private network so LAN devices can query HomeShield."""
    try:
        check = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={FW_RULE_NAME}"],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
        )
        if check.returncode == 0:
            return True, "Firewall UDP 53: OK"
        add = subprocess.run(
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={FW_RULE_NAME}",
                "dir=in",
                "action=allow",
                "protocol=UDP",
                "localport=53",
                "profile=private",
            ],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
        )
        if add.returncode == 0:
            return True, "Firewall UDP 53: Added"
        return False, f"Firewall error: {(add.stderr or add.stdout).strip()}"
    except Exception as e:
        return False, f"Firewall exception: {e}"


def set_windows_dns_local(iface: str) -> tuple[bool, str]:
    res4 = subprocess.run(
        ["netsh", "interface", "ip", "set", "dns", f"name={iface}", "static", "127.0.0.1"],
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )
    subprocess.run(
        ["netsh", "interface", "ipv6", "set", "dnsservers", f"name={iface}", "static", "::1", "validate=no"],
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=CREATE_NO_WINDOW)
    if res4.returncode == 0:
        return True, f"Windows DNS ({iface}) -> 127.0.0.1 & ::1"
    return False, (res4.stderr or res4.stdout).strip()


def restore_windows_dns_dhcp(iface: str | None) -> tuple[bool, str]:
    targets = [iface] if iface else ["Ethernet", "Wi-Fi"]
    ok_any = False
    last_err = ""
    for name in targets:
        if not name:
            continue
        res = subprocess.run(
            ["netsh", "interface", "ip", "set", "dns", f"name={name}", "dhcp"],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
        )
        subprocess.run(
            ["netsh", "interface", "ipv6", "set", "dnsservers", f"name={name}", "dhcp"],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
        )
        if res.returncode == 0:
            ok_any = True
        else:
            last_err = (res.stderr or res.stdout).strip()
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=CREATE_NO_WINDOW)
    if ok_any:
        return True, f"Windows DNS ({', '.join(t for t in targets if t)}) -> DHCP (IPv4+IPv6 Auto)"
    return False, last_err or "No interface restored"


class HomeShieldApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("🛡️ HomeShield Control (LAN + PC)")
        self.root.geometry("580x540")
        self.root.minsize(540, 510)
        self.root.resizable(True, True)
        self.root.configure(bg="#0f172a")

        self.dns_proc: subprocess.Popen | None = None
        self.lan_ip = get_lan_ip()
        self.iface_name = get_active_interface_name(self.lan_ip)
        self.fw_status = "Checking..."

        # Ensure DNS is always restored if Python exits cleanly
        atexit.register(self.cleanup_on_exit)

        # Header
        tk.Label(
            root,
            text="🛡️ HomeShield (LAN + PC)",
            font=("Segoe UI", 18, "bold"),
            fg="#f8fafc",
            bg="#0f172a",
        ).pack(pady=(14, 2))

        self.status_label = tk.Label(
            root,
            text="กำลังตรวจสอบสถานะ...",
            font=("Segoe UI", 11, "bold"),
            fg="#94a3b8",
            bg="#0f172a",
        )
        self.status_label.pack(pady=(0, 8))

        # Big ON / OFF Toggle Button
        self.toggle_btn = tk.Button(
            root,
            text="...",
            font=("Segoe UI", 14, "bold"),
            width=30,
            height=2,
            bd=0,
            cursor="hand2",
            command=self.on_toggle,
        )
        self.toggle_btn.pack(pady=8)

        # Info Box
        self.info_label = tk.Label(
            root,
            text="",
            font=("Consolas", 10),
            fg="#cbd5e1",
            bg="#1e293b",
            justify="left",
            anchor="w",
            padx=14,
            pady=10,
        )
        self.info_label.pack(fill="x", padx=20, pady=(8, 8))

        # Router DHCP Hint Box
        self.router_hint = tk.Label(
            root,
            text=f"💡 ป้องกันทั้งบ้าน: ตั้ง DNS ในเร้าเตอร์ (DHCP) -> Primary: {self.lan_ip} | Secondary: 1.1.1.1",
            font=("Segoe UI", 9, "bold"),
            fg="#38bdf8",
            bg="#0f172a",
            wraplength=540,
        )
        self.router_hint.pack(pady=(0, 10))

        # Quick Domain Check
        check_frame = tk.Frame(root, bg="#0f172a")
        check_frame.pack(pady=(2, 6))

        self.domain_var = tk.StringVar(value="doubleclick.net")
        tk.Entry(
            check_frame,
            textvariable=self.domain_var,
            font=("Consolas", 11),
            width=30,
            bg="#1e293b",
            fg="#f8fafc",
            insertbackground="#f8fafc",
            bd=1,
            relief="flat",
        ).pack(side="left", padx=(0, 8), ipady=5)

        tk.Button(
            check_frame,
            text="ทดสอบโดเมน",
            font=("Segoe UI", 10, "bold"),
            bg="#334155",
            fg="#f8fafc",
            activebackground="#475569",
            activeforeground="#ffffff",
            bd=0,
            padx=14,
            pady=5,
            cursor="hand2",
            command=self.on_check_domain,
        ).pack(side="left")

        self.check_result = tk.Label(
            root,
            text="",
            font=("Consolas", 10),
            fg="#94a3b8",
            bg="#0f172a",
            wraplength=530,
            justify="center",
        )
        self.check_result.pack(pady=(4, 8), padx=16)

        # Bottom Actions
        btn_frame = tk.Frame(root, bg="#0f172a")
        btn_frame.pack(pady=(4, 14))

        self.update_btn = tk.Button(
            btn_frame,
            text="🔄 อัปเดตบล็อกลิสต์",
            font=("Segoe UI", 10),
            bg="#1e293b",
            fg="#e2e8f0",
            activebackground="#334155",
            activeforeground="#ffffff",
            bd=0,
            padx=14,
            pady=7,
            cursor="hand2",
            command=self.on_update_feeds,
        )
        self.update_btn.pack(side="left", padx=6)

        self.restore_btn = tk.Button(
            btn_frame,
            text="🚨 กู้คืน DNS (DHCP)",
            font=("Segoe UI", 10, "bold"),
            bg="#7f1d1d",
            fg="#fecaca",
            activebackground="#991b1b",
            activeforeground="#ffffff",
            bd=0,
            padx=14,
            pady=7,
            cursor="hand2",
            command=self.on_emergency_restore,
        )
        self.restore_btn.pack(side="left", padx=6)

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        _, self.fw_status = ensure_firewall_rule()
        self.refresh_ui(sync_dns=True)

    def run_cli(self, args: list[str]) -> str:
        res = subprocess.run(
            [str(CLI_EXE), *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
        )
        return (res.stdout or res.stderr).strip()

    def is_active(self) -> bool:
        return not PAUSED_FLAG.exists()

    def start_dns_sinkhole(self) -> None:
        if self.dns_proc and self.dns_proc.poll() is None:
            return
        if not HOSTS_FILE.exists():
            return
        self.dns_proc = subprocess.Popen(
            [
                str(CLI_EXE),
                "dns-test",
                "--bind",
                DNS_BIND,
                "--bind-v6",
                "[::]:53",
                "--upstream",
                "1.1.1.1:53",
            ],
            cwd=str(ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
        if self.iface_name:
            ok, msg = set_windows_dns_local(self.iface_name)
            self.check_result.config(text=msg, fg="#4ade80" if ok else "#f87171")

    def stop_dns_sinkhole(self) -> None:
        if self.dns_proc and self.dns_proc.poll() is None:
            self.dns_proc.terminate()
            try:
                self.dns_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.dns_proc.kill()
        self.dns_proc = None
        ok, msg = restore_windows_dns_dhcp(self.iface_name)
        if hasattr(self, "check_result"):
            self.check_result.config(text=msg, fg="#facc15" if ok else "#f87171")

    def refresh_ui(self, sync_dns: bool = False) -> None:
        active = self.is_active()
        if sync_dns:
            if active:
                self.start_dns_sinkhole()
            else:
                self.stop_dns_sinkhole()

        status_out = self.run_cli(["status"])
        dns_running = self.dns_proc and self.dns_proc.poll() is None
        dns_state = f"RUNNING ({DNS_BIND})" if dns_running else "STOPPED"
        iface_str = self.iface_name or "Unknown"

        if active:
            self.status_label.config(text="● สถานะ: เปิดการป้องกันอยู่ (ACTIVE)", fg="#4ade80")
            self.toggle_btn.config(
                text="⏸️  ปิดการป้องกันชั่วคราว (OFF)",
                bg="#16a34a",
                fg="#ffffff",
                activebackground="#15803d",
                activeforeground="#ffffff",
            )
        else:
            self.status_label.config(text="● สถานะ: พักการป้องกัน (PAUSED)", fg="#facc15")
            self.toggle_btn.config(
                text="▶️  เปิดการป้องกัน (ON)",
                bg="#d97706",
                fg="#ffffff",
                activebackground="#b45309",
                activeforeground="#ffffff",
            )

        self.info_label.config(
            text=(
                f"{status_out}\n"
                f"DNS_SERVER : {dns_state}\n"
                f"LAN_IP     : {self.lan_ip} (Interface: {iface_str})\n"
                f"FIREWALL   : {self.fw_status}"
            )
        )

    def on_toggle(self) -> None:
        self.run_cli(["toggle"])
        self.refresh_ui(sync_dns=True)

    def on_emergency_restore(self) -> None:
        if self.is_active():
            self.run_cli(["toggle"])
        self.stop_dns_sinkhole()
        ok, msg = restore_windows_dns_dhcp(self.iface_name)
        self.check_result.config(text=f"🚨 {msg}", fg="#4ade80" if ok else "#f87171")
        self.refresh_ui(sync_dns=False)

    def on_check_domain(self) -> None:
        dom = self.domain_var.get().strip()
        if not dom:
            return
        out = self.run_cli(["check", dom])
        color = "#f87171" if "BLOCKED" in out else ("#38bdf8" if "WHITELISTED" in out else "#4ade80")
        self.check_result.config(text=out, fg=color)

    def on_update_feeds(self) -> None:
        self.update_btn.config(state="disabled", text="⏳ กำลังอัปเดต...")
        self.check_result.config(text="กำลังดึงบล็อกลิสต์ล่าสุด...", fg="#94a3b8")

        def worker() -> None:
            res = subprocess.run(
                [str(AGG_EXE)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                creationflags=CREATE_NO_WINDOW,
            )
            last_line = (res.stdout.strip().splitlines() or ["Done"])[-1]
            self.root.after(0, lambda: self._after_update(last_line))

        threading.Thread(target=worker, daemon=True).start()

    def _after_update(self, summary: str) -> None:
        self.update_btn.config(state="normal", text="🔄 อัปเดตบล็อกลิสต์")
        self.check_result.config(text=summary, fg="#4ade80")
        if self.is_active():
            self.stop_dns_sinkhole()
            self.start_dns_sinkhole()
        self.refresh_ui(sync_dns=False)

    def cleanup_on_exit(self) -> None:
        if self.dns_proc and self.dns_proc.poll() is None:
            self.dns_proc.terminate()
        restore_windows_dns_dhcp(self.iface_name)

    def on_close(self) -> None:
        self.cleanup_on_exit()
        self.root.destroy()


def main() -> None:
    if "--no-elevate" not in sys.argv and not is_admin():
        relaunch_as_admin()
        return
    root = tk.Tk()
    HomeShieldApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
