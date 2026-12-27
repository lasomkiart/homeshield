mod engine;

use clap::Parser;
use engine::{enforce_iptables_rules, sync_blocklist, write_paused_hosts, DaemonPaths, SyncOutcome};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "homeshield-daemon",
    about = "Ultra-lightweight autonomous DNS sinkhole supervisor for HomeShield routers"
)]
struct Args {
    /// Blocklist URL (https://... or file://...)
    #[arg(long)]
    url: String,

    /// State directory for sidecars and staging (RAM/tmpfs recommended)
    #[arg(long, default_value = "/var/tmp/homeshield")]
    state_dir: PathBuf,

    /// Active hosts file read by dnsmasq
    #[arg(long, default_value = "/var/tmp/hosts")]
    active_hosts: PathBuf,

    /// Sync interval in seconds (default: 86400 = 24h)
    #[arg(long, default_value_t = 86400)]
    interval: u64,

    /// LAN bridge interface for iptables anti-bypass rules
    #[arg(long, default_value = "br0")]
    lan_iface: String,

    /// Run a single sync pass and exit (useful for cron/testing)
    #[arg(long, default_value_t = false)]
    once: bool,

    /// Skip iptables enforcement (useful for local non-router testing)
    #[arg(long, default_value_t = false)]
    no_iptables: bool,

    /// Skip dnsmasq SIGHUP reload
    #[arg(long, default_value_t = false)]
    no_reload: bool,
}

fn main() {
    let args = Args::parse();
    let paths = DaemonPaths::new(args.state_dir.clone(), args.active_hosts.clone());

    println!(
        "[homeshield-daemon] starting (interval={}s, active_hosts={})",
        args.interval,
        paths.active_hosts.display()
    );

    loop {
        if paths.paused_flag.exists() {
            println!("[homeshield-daemon] PAUSED flag detected; keeping pass-through hosts.");
            let _ = write_paused_hosts(&paths, !args.no_reload);
        } else {
            if !args.no_iptables {
                enforce_iptables_rules(&args.lan_iface);
            }
            match sync_blocklist(&args.url, &paths, 30, !args.no_reload) {
                Ok(SyncOutcome::Updated { domains, fnv1a }) => {
                    println!(
                        "[homeshield-daemon] UPDATED: {} domains active (FNV-1a: {})",
                        domains, fnv1a
                    );
                }
                Ok(SyncOutcome::SkippedUnchanged { fnv1a }) => {
                    println!(
                        "[homeshield-daemon] UNCHANGED (FNV-1a: {}): zero flash write",
                        fnv1a
                    );
                }
                Ok(SyncOutcome::SkippedNtpDesync) => {
                    eprintln!("[homeshield-daemon] NTP desync detected (clock < 2024); deferring sync.");
                }
                Ok(SyncOutcome::SkippedPaused) => {
                    println!("[homeshield-daemon] PAUSED; skipping sync.");
                }
                Err(e) => {
                    eprintln!("[homeshield-daemon] sync error (Fail-Closed, keeping previous rules): {e}");
                }
            }
        }

        if args.once {
            break;
        }
        thread::sleep(Duration::from_secs(args.interval));
    }
}
