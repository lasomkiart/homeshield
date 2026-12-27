#!/usr/bin/env python3
"""HomeShield Router Remote Control (ASUS TUF-AX5400 via SSH).

Controls HomeShield running on the ASUS TUF-AX5400 router (192.168.2.1)
without modifying Windows DNS or requiring Administrator privileges.
Closing this window leaves HomeShield active on the router 24/7.
"""

import gzip
import shutil
import subprocess
import threading
import tkinter as tk
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGG_EXE = ROOT / "rust" / "target" / "release" / "homeshield-aggregator.exe"
CLI_EXE = ROOT / "rust" / "target" / "release" / "homeshield-cli.exe"
HOSTS_TXT = ROOT / "dist" / "hosts.txt"
HOSTS_GZ = ROOT / "dist" / "hosts.txt.gz"

ROUTER_HOST = "Latuf@192.168.2.1"
SSH_PORT = "22"
CREATE_NO_WINDOW = 0x08000000


def run_ssh(remote_cmd: str, timeout: int = 15) -> tuple[bool, str]:
    try:
        res = subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                "-p",
                SSH_PORT,
                ROUTER_HOST,
                remote_cmd,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        out = (res.stdout or res.stderr).strip()
        return res.returncode == 0, out
    except Exception as e:
        return False, str(e)


class RouterControlApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("🛡️ HomeShield — TUF-AX5400 Remote")
        self.root.geometry("560x470")
        self.root.minsize(520, 440)
        self.root.resizable(True, True)
        self.root.configure(bg="#0f172a")

        self.is_active = False

        tk.Label(
            root,
            text="🛡️ HomeShield (TUF-AX5400)",
            font=("Segoe UI", 18, "bold"),
            fg="#f8fafc",
            bg="#0f172a",
        ).pack(pady=(16, 2))

        self.status_label = tk.Label(
            root,
            text="กำลังเชื่อมต่อเร้าเตอร์...",
            font=("Segoe UI", 11, "bold"),
            fg="#94a3b8",
            bg="#0f172a",
        )
        self.status_label.pack(pady=(0, 8))

        self.toggle_btn = tk.Button(
            root,
            text="กำลังโหลด...",
            font=("Segoe UI", 14, "bold"),
            width=30,
            height=2,
            bd=0,
            cursor="hand2",
            command=self.on_toggle,
        )
        self.toggle_btn.pack(pady=10)

        self.info_label = tk.Label(
            root,
            text="กำลังอ่านสถานะจาก 192.168.2.1...",
            font=("Consolas", 10),
            fg="#cbd5e1",
            bg="#1e293b",
            justify="left",
            anchor="w",
            padx=14,
            pady=10,
        )
        self.info_label.pack(fill="x", padx=20, pady=(8, 10))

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
            text="ปิดหน้าต่างนี้ได้ตลอดเวลา — เร้าเตอร์จะยังป้องกันอยู่ 24 ชม.",
            font=("Segoe UI", 9),
            fg="#38bdf8",
            bg="#0f172a",
            wraplength=510,
            justify="center",
        )
        self.check_result.pack(pady=(4, 8), padx=16)

        # Bottom Actions
        btn_frame = tk.Frame(root, bg="#0f172a")
        btn_frame.pack(pady=(4, 14))

        self.update_btn = tk.Button(
            btn_frame,
            text="🔄 อัปเดตบล็อกลิสต์ขึ้นเร้าเตอร์",
            font=("Segoe UI", 10, "bold"),
            bg="#1e293b",
            fg="#e2e8f0",
            activebackground="#334155",
            activeforeground="#ffffff",
            bd=0,
            padx=16,
            pady=7,
            cursor="hand2",
            command=self.on_update_router,
        )
        self.update_btn.pack(side="left", padx=6)

        self.refresh_btn = tk.Button(
            btn_frame,
            text="🔍 รีเฟรชสถานะ",
            font=("Segoe UI", 10),
            bg="#1e293b",
            fg="#cbd5e1",
            activebackground="#334155",
            activeforeground="#ffffff",
            bd=0,
            padx=14,
            pady=7,
            cursor="hand2",
            command=self.refresh_status_async,
        )
        self.refresh_btn.pack(side="left", padx=6)

        self.refresh_status_async()

    def refresh_status_async(self) -> None:
        def worker() -> None:
            cmd = (
                "if [ -f /jffs/homeshield/homeshield.paused ]; then echo STATE:PAUSED; else echo STATE:ACTIVE; fi; "
                "if [ ! -f /jffs/homeshield/homeshield.paused ] && [ ! -s /tmp/homeshield/hosts.txt ]; then sh /jffs/homeshield/start.sh >/dev/null 2>&1; killall -HUP dnsmasq 2>/dev/null || true; fi; "
                "if [ -f /jffs/homeshield/homeshield.paused ]; then echo 0; else cat /jffs/homeshield/hosts.count 2>/dev/null || echo 0; fi; "
                "df -h /jffs | tail -n 1"
            )
            ok, out = run_ssh(cmd)
            self.root.after(0, lambda: self._apply_status(ok, out))

        threading.Thread(target=worker, daemon=True).start()

    def _apply_status(self, ok: bool, out: str) -> None:
        if not ok:
            self.status_label.config(text="● เชื่อมต่อเร้าเตอร์ไม่สำเร็จ", fg="#f87171")
            self.toggle_btn.config(text="ลองเชื่อมต่อใหม่", bg="#475569", fg="#ffffff")
            self.info_label.config(text=f"SSH Error:\n{out}")
            return

        lines = out.splitlines()
        state_line = lines[0] if len(lines) > 0 else "STATE:UNKNOWN"
        count_line = lines[1] if len(lines) > 1 else "0"
        jffs_line = lines[2] if len(lines) > 2 else ""

        self.is_active = state_line == "STATE:ACTIVE"
        if self.is_active:
            self.status_label.config(text="● สถานะบนเร้าเตอร์: เปิดป้องกันทั้งบ้าน (ACTIVE)", fg="#4ade80")
            self.toggle_btn.config(
                text="⏸️  ปิดการป้องกันชั่วคราว (OFF)",
                bg="#16a34a",
                fg="#ffffff",
                activebackground="#15803d",
                activeforeground="#ffffff",
                state="normal",
            )
        else:
            self.status_label.config(text="● สถานะบนเร้าเตอร์: พักการป้องกัน (PAUSED)", fg="#facc15")
            self.toggle_btn.config(
                text="▶️  เปิดการป้องกันทั้งบ้าน (ON)",
                bg="#d97706",
                fg="#ffffff",
                activebackground="#b45309",
                activeforeground="#ffffff",
                state="normal",
            )

        self.info_label.config(
            text=(
                f"ROUTER         : TUF-AX5400 (192.168.2.1)\n"
                f"BLOCKED_DOMAINS: {count_line}\n"
                f"JFFS_FLASH     : {' '.join(jffs_line.split())}"
            )
        )

    def on_toggle(self) -> None:
        self.toggle_btn.config(state="disabled", text="⏳ กำลังสลับสถานะบนเร้าเตอร์...")

        def worker() -> None:
            ok, out = run_ssh("/jffs/homeshield/toggle.sh", timeout=30)
            self.root.after(0, lambda: self._after_toggle(ok, out))

        threading.Thread(target=worker, daemon=True).start()

    def _after_toggle(self, ok: bool, out: str) -> None:
        if ok:
            self.check_result.config(text=f"เร้าเตอร์ตอบกลับ: {out}", fg="#4ade80")
        else:
            self.check_result.config(text=f"เกิดข้อผิดพลาด: {out}", fg="#f87171")
        self.refresh_status_async()

    def on_check_domain(self) -> None:
        dom = self.domain_var.get().strip()
        if not dom or not CLI_EXE.exists():
            return
        res = subprocess.run(
            [str(CLI_EXE), "check", dom],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
        )
        out = (res.stdout or res.stderr).strip()
        color = "#f87171" if "BLOCKED" in out else ("#38bdf8" if "WHITELISTED" in out else "#4ade80")
        self.check_result.config(text=out, fg=color)

    def on_update_router(self) -> None:
        self.update_btn.config(state="disabled", text="⏳ กำลังดึงฟีด & อัปโหลด...")
        self.check_result.config(text="กำลังรวมบล็อกลิสต์ล่าสุดและส่งขึ้น TUF-AX5400...", fg="#94a3b8")

        def worker() -> None:
            res = subprocess.run(
                [str(AGG_EXE)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                creationflags=CREATE_NO_WINDOW,
            )
            if res.returncode != 0:
                err = (res.stderr or res.stdout).strip()
                self.root.after(0, lambda: self._after_update(False, err))
                return

            with open(HOSTS_TXT, "rb") as f_in, gzip.open(HOSTS_GZ, "wb", compresslevel=9) as f_out:
                shutil.copyfileobj(f_in, f_out)

            scp_res = subprocess.run(
                ["scp", "-O", "-o", "BatchMode=yes", "-P", SSH_PORT, str(HOSTS_GZ), f"{ROUTER_HOST}:/jffs/homeshield/hosts.txt.gz"],
                capture_output=True,
                text=True,
                creationflags=CREATE_NO_WINDOW,
            )
            if scp_res.returncode != 0:
                err = (scp_res.stderr or scp_res.stdout).strip()
                self.root.after(0, lambda: self._after_update(False, err))
                return

            ok, out = run_ssh("sh /jffs/homeshield/start.sh && killall -HUP dnsmasq", timeout=30)
            summary = (res.stdout.strip().splitlines() or ["Updated"])[-1]
            self.root.after(0, lambda: self._after_update(ok, summary if ok else out))

        threading.Thread(target=worker, daemon=True).start()

    def _after_update(self, ok: bool, msg: str) -> None:
        self.update_btn.config(state="normal", text="🔄 อัปเดตบล็อกลิสต์ขึ้นเร้าเตอร์")
        self.check_result.config(text=msg, fg="#4ade80" if ok else "#f87171")
        self.refresh_status_async()


def main() -> None:
    root = tk.Tk()
    RouterControlApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
