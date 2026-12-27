#!/usr/bin/env python3
"""HomeShield Python CLI Wrapper (Zero External Dependencies).

Provides convenient commands mirroring the Rust CLI & Aggregator workflow.
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CARGO_TOML = ROOT / "rust" / "Cargo.toml"


def run_cargo(package: str, extra_args: list[str]) -> int:
    cmd = [
        "cargo",
        "run",
        "--release",
        "--manifest-path",
        str(CARGO_TOML),
        "-p",
        package,
        "--",
        *extra_args,
    ]
    return subprocess.call(cmd, cwd=str(ROOT))


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="homeshield.py",
        description="HomeShield Management Wrapper (Modules 1-3)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Aggregate feeds into dist/hosts.txt")
    p_build.add_argument("--offline-sample", action="store_true", help="Build offline sample list")
    p_build.add_argument("--dual-stack", action="store_true", help="Include IPv6 :: sinkhole lines")

    sub.add_parser("status", help="Show HomeShield status & FNV-1a checksum")
    sub.add_parser("toggle", help="Toggle ACTIVE / PAUSED state")

    p_check = sub.add_parser("check", help="Check whether a domain is blocked or allowed")
    p_check.add_argument("domain", help="Domain name to inspect")

    p_wl = sub.add_parser("whitelist", help="Manage whitelist.txt")
    p_wl.add_argument("action", choices=["list", "add", "remove"])
    p_wl.add_argument("--domain", help="Domain to add/remove")

    p_dns = sub.add_parser("dns-test", help="Start local UDP DNS sinkhole tester")
    p_dns.add_argument("--bind", default="127.0.0.1:5353")
    p_dns.add_argument("--upstream", default="1.1.1.1:53")

    p_plan = sub.add_parser("deploy-plan", help="Show router deployment & rollback commands")
    p_plan.add_argument("--ip", default="192.168.1.1")
    p_plan.add_argument("--engine", default="auto", choices=["auto", "rust", "shell"])

    args = parser.parse_args()

    if args.cmd == "build":
        extra = []
        if args.offline_sample:
            extra.append("--offline-sample")
        if args.dual_stack:
            extra.append("--dual-stack")
        return run_cargo("homeshield-aggregator", extra)

    if args.cmd == "status":
        return run_cargo("homeshield-cli", ["status"])

    if args.cmd == "toggle":
        return run_cargo("homeshield-cli", ["toggle"])

    if args.cmd == "check":
        return run_cargo("homeshield-cli", ["check", args.domain])

    if args.cmd == "whitelist":
        extra = ["whitelist", args.action]
        if args.action in ("add", "remove"):
            if not args.domain:
                print("Error: --domain is required for add/remove", file=sys.stderr)
                return 2
            extra.append(args.domain)
        return run_cargo("homeshield-cli", extra)

    if args.cmd == "dns-test":
        return run_cargo("homeshield-cli", ["dns-test", "--bind", args.bind, "--upstream", args.upstream])

    if args.cmd == "deploy-plan":
        return run_cargo("homeshield-cli", ["deploy-plan", "--ip", args.ip, "--engine", args.engine])

    return 0


if __name__ == "__main__":
    os.environ.setdefault("RUST_BACKTRACE", "0")
    raise SystemExit(main())
