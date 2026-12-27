use homeshield_core::fnv1a::{Fnv1a64, STREAM_BUF_SIZE};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Minimum valid Unix timestamp (2024-01-01T00:00:00Z) for NTP Desync Guard.
const MIN_VALID_UNIX_TS: u64 = 1_704_067_200;

#[derive(Debug, Clone)]
pub struct DaemonPaths {
    pub state_dir: PathBuf,
    pub active_hosts: PathBuf,
    pub ram_staging: PathBuf,
    pub fnv_sidecar: PathBuf,
    pub count_sidecar: PathBuf,
    pub paused_flag: PathBuf,
}

impl DaemonPaths {
    pub fn new(state_dir: PathBuf, active_hosts: PathBuf) -> Self {
        let ram_staging = state_dir.join("hosts.staging.tmp");
        let fnv_sidecar = state_dir.join("hosts.fnv1a");
        let count_sidecar = state_dir.join("hosts.count");
        let paused_flag = state_dir.join("homeshield.paused");
        Self {
            state_dir,
            active_hosts,
            ram_staging,
            fnv_sidecar,
            count_sidecar,
            paused_flag,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    SkippedUnchanged { fnv1a: String },
    Updated { domains: usize, fnv1a: String },
    SkippedNtpDesync,
    SkippedPaused,
}

/// Returns true if the router clock looks synchronized (not stuck in 1970).
pub fn is_clock_synced() -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    now >= MIN_VALID_UNIX_TS
}

/// Read O(1) cached domain count from sidecar file.
#[allow(dead_code)]
pub fn read_cached_domain_count(paths: &DaemonPaths) -> usize {
    fs::read_to_string(&paths.count_sidecar)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0)
}

/// Read stored FNV-1a hex checksum from sidecar file.
pub fn read_cached_fnv1a(paths: &DaemonPaths) -> Option<String> {
    fs::read_to_string(&paths.fnv_sidecar)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Stream from a reader into staging file using a fixed 128 KB buffer,
/// computing FNV-1a checksum and counting blocked domain entries in a single pass.
fn stream_stage_and_hash<R: Read>(
    reader: R,
    staging_path: &Path,
) -> io::Result<(String, usize)> {
    let mut buf_reader = BufReader::with_capacity(STREAM_BUF_SIZE, reader);
    let out_file = File::create(staging_path)?;
    let mut writer = BufWriter::with_capacity(STREAM_BUF_SIZE, out_file);
    let mut hasher = Fnv1a64::new();
    let mut line = String::with_capacity(128);
    let mut domain_count = 0usize;

    loop {
        line.clear();
        let n = buf_reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        if line.starts_with("0.0.0.0 ") {
            domain_count += 1;
        }
        writer.write_all(line.as_bytes())?;
        hasher.update(line.as_bytes());
    }
    writer.flush()?;
    Ok((hasher.finish_hex(), domain_count))
}

/// Perform a Zero-Flash-Wear delta sync from a URL or local `file://` source.
pub fn sync_blocklist(
    source_url: &str,
    paths: &DaemonPaths,
    timeout_secs: u64,
    reload_dnsmasq: bool,
) -> Result<SyncOutcome, Box<dyn std::error::Error>> {
    if !is_clock_synced() {
        return Ok(SyncOutcome::SkippedNtpDesync);
    }
    if paths.paused_flag.exists() {
        return Ok(SyncOutcome::SkippedPaused);
    }

    fs::create_dir_all(&paths.state_dir)?;
    if let Some(parent) = paths.active_hosts.parent() {
        fs::create_dir_all(parent)?;
    }

    let (new_hash, domain_count) = if let Some(local_file) = source_url.strip_prefix("file://") {
        let f = File::open(local_file)?;
        stream_stage_and_hash(f, &paths.ram_staging)?
    } else {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(timeout_secs))
            .user_agent("HomeShield-Daemon/0.1")
            .build();
        let resp = agent.get(source_url).call()?;
        stream_stage_and_hash(resp.into_reader(), &paths.ram_staging)?
    };

    // Fail-Closed Guard: refuse empty/corrupt blocklist downloads
    if domain_count == 0 {
        let _ = fs::remove_file(&paths.ram_staging);
        return Err("Fail-Closed: downloaded blocklist has 0 domains; keeping existing rules".into());
    }

    // Zero-Flash-Wear Check: skip write if FNV-1a matches active list
    if paths.active_hosts.exists() {
        if let Some(existing) = read_cached_fnv1a(paths) {
            if existing == new_hash {
                let _ = fs::remove_file(&paths.ram_staging);
                return Ok(SyncOutcome::SkippedUnchanged { fnv1a: new_hash });
            }
        }
    }

    // Atomic swap (rename within same fs, fallback to copy+remove across mounts)
    if fs::rename(&paths.ram_staging, &paths.active_hosts).is_err() {
        fs::copy(&paths.ram_staging, &paths.active_hosts)?;
        let _ = fs::remove_file(&paths.ram_staging);
    }

    // Persist Cache-Aside sidecars
    fs::write(&paths.fnv_sidecar, format!("{new_hash}\n"))?;
    fs::write(&paths.count_sidecar, format!("{domain_count}\n"))?;

    if reload_dnsmasq {
        signal_dnsmasq_reload();
    }

    Ok(SyncOutcome::Updated {
        domains: domain_count,
        fnv1a: new_hash,
    })
}

/// Level 1 Soft-Rollback: swap active hosts to minimal localhost-only file.
pub fn write_paused_hosts(paths: &DaemonPaths, reload_dnsmasq: bool) -> io::Result<()> {
    if let Some(parent) = paths.active_hosts.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&paths.active_hosts, "127.0.0.1 localhost\n::1 localhost\n")?;
    if reload_dnsmasq {
        signal_dnsmasq_reload();
    }
    Ok(())
}

/// Send SIGHUP to dnsmasq so it reloads hosts in < 100 ms with zero dropped connections.
pub fn signal_dnsmasq_reload() {
    #[cfg(unix)]
    {
        let _ = Command::new("killall").args(["-HUP", "dnsmasq"]).status();
    }
    #[cfg(not(unix))]
    {
        println!("[daemon] (non-unix host) skipping `killall -HUP dnsmasq`");
    }
}

/// Enforce anti-bypass iptables/ip6tables rules on Linux routers.
pub fn enforce_iptables_rules(lan_iface: &str) {
    #[cfg(target_os = "linux")]
    {
        let ipv4_rules = [
            ["-t", "nat", "-C", "PREROUTING", "-i", lan_iface, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "53"],
            ["-t", "nat", "-C", "PREROUTING", "-i", lan_iface, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "53"],
        ];
        for check in &ipv4_rules {
            let exists = Command::new("iptables").args(check).status().map(|s| s.success()).unwrap_or(false);
            if !exists {
                let mut add = check.to_vec();
                add[2] = "-A";
                let _ = Command::new("iptables").args(&add).status();
            }
        }
        // Block IPv6 DNS & DoT bypass on port 53 and 853
        for port in ["53", "853"] {
            for proto in ["udp", "tcp"] {
                let check = ["-C", "FORWARD", "-i", lan_iface, "-p", proto, "--dport", port, "-j", "REJECT"];
                let exists = Command::new("ip6tables").args(check).status().map(|s| s.success()).unwrap_or(false);
                if !exists {
                    let add = ["-I", "FORWARD", "-i", lan_iface, "-p", proto, "--dport", port, "-j", "REJECT"];
                    let _ = Command::new("ip6tables").args(add).status();
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = lan_iface;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn zero_wear_delta_skips_unchanged() {
        let tmp = env::temp_dir().join("homeshield_daemon_test");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src = tmp.join("source_hosts.txt");
        fs::write(&src, "127.0.0.1 localhost\n0.0.0.0 ads.example.com\n0.0.0.0 scam.test\n").unwrap();

        let paths = DaemonPaths::new(tmp.join("state"), tmp.join("active_hosts"));
        let url = format!("file://{}", src.display());

        let first = sync_blocklist(&url, &paths, 10, false).unwrap();
        assert!(matches!(first, SyncOutcome::Updated { domains: 2, .. }));
        assert_eq!(read_cached_domain_count(&paths), 2);

        let second = sync_blocklist(&url, &paths, 10, false).unwrap();
        assert!(matches!(second, SyncOutcome::SkippedUnchanged { .. }));

        let _ = fs::remove_dir_all(&tmp);
    }
}
