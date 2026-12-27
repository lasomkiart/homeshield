use clap::Parser;
use homeshield_core::config::{load_feeds_config, FeedEntry};
use homeshield_core::fnv1a::{Fnv1a64, STREAM_BUF_SIZE};
use homeshield_core::parser::{is_valid_domain, is_whitelisted, load_whitelist, parse_line};
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Parser, Debug)]
#[command(
    name = "homeshield-aggregator",
    about = "Tier 0 Threat Intelligence Aggregator for HomeShield"
)]
struct Args {
    /// Path to feeds.toml configuration
    #[arg(long, default_value = "config/feeds.toml")]
    feeds: PathBuf,

    /// Path to whitelist.txt
    #[arg(long, default_value = "config/whitelist.txt")]
    whitelist: PathBuf,

    /// Output path for compiled hosts.txt
    #[arg(long, default_value = "dist/hosts.txt")]
    output: PathBuf,

    /// Output path for metadata JSON (domain count, fnv1a hash, feed stats)
    #[arg(long, default_value = "dist/meta.json")]
    meta: PathBuf,

    /// Also emit IPv6 (::) sinkhole lines in addition to IPv4 (0.0.0.0)
    #[arg(long, default_value_t = false)]
    dual_stack: bool,

    /// HTTP timeout per feed in seconds
    #[arg(long, default_value_t = 30)]
    timeout: u64,

    /// Generate a local offline sample blocklist without network access
    #[arg(long, default_value_t = false)]
    offline_sample: bool,
}

#[derive(Debug, Serialize)]
struct FeedStat {
    name: String,
    category: String,
    domains_parsed: usize,
    status: String,
    elapsed_ms: u128,
}

#[derive(Debug, Serialize)]
struct BuildMeta {
    generated_unix: u64,
    total_domains: usize,
    whitelisted_skipped: usize,
    fnv1a_64: String,
    dual_stack: bool,
    feeds: Vec<FeedStat>,
}

fn fetch_feed(entry: &FeedEntry, timeout_secs: u64) -> (FeedStat, Vec<String>) {
    let start = Instant::now();
    let mut parsed = Vec::new();

    // Support local file:// feeds for testing or custom private lists
    if let Some(local_path) = entry.url.strip_prefix("file://") {
        match File::open(local_path) {
            Ok(f) => {
                let reader = BufReader::new(f);
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(d) = parse_line(&line, entry.format) {
                        parsed.push(d);
                    }
                }
                return (
                    FeedStat {
                        name: entry.name.clone(),
                        category: entry.category.clone(),
                        domains_parsed: parsed.len(),
                        status: "ok (local)".to_string(),
                        elapsed_ms: start.elapsed().as_millis(),
                    },
                    parsed,
                );
            }
            Err(e) => {
                return (
                    FeedStat {
                        name: entry.name.clone(),
                        category: entry.category.clone(),
                        domains_parsed: 0,
                        status: format!("error: {e}"),
                        elapsed_ms: start.elapsed().as_millis(),
                    },
                    parsed,
                );
            }
        }
    }

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("HomeShield-Aggregator/0.1")
        .build();

    match agent.get(&entry.url).call() {
        Ok(resp) => {
            let reader = BufReader::new(resp.into_reader());
            for line in reader.lines().map_while(Result::ok) {
                if let Some(d) = parse_line(&line, entry.format) {
                    parsed.push(d);
                }
            }
            (
                FeedStat {
                    name: entry.name.clone(),
                    category: entry.category.clone(),
                    domains_parsed: parsed.len(),
                    status: "ok".to_string(),
                    elapsed_ms: start.elapsed().as_millis(),
                },
                parsed,
            )
        }
        Err(e) => (
            FeedStat {
                name: entry.name.clone(),
                category: entry.category.clone(),
                domains_parsed: 0,
                status: format!("error: {e}"),
                elapsed_ms: start.elapsed().as_millis(),
            },
            parsed,
        ),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let start_total = Instant::now();

    let cfg = load_feeds_config(&args.feeds)?;
    let whitelist = Arc::new(load_whitelist(&args.whitelist)?);

    // Pre-size HashSet (Builder Pattern) to avoid repeated rehashes
    let mut unique_domains: HashSet<String> = HashSet::with_capacity(300_000);
    let mut feed_stats: Vec<FeedStat> = Vec::new();
    let mut whitelisted_skipped: usize = 0;

    if args.offline_sample {
        let sample_domains = [
            "doubleclick.net",
            "pagead2.googlesyndication.com",
            "adservice.google.com",
            "analytics.tiktok.com",
            "telemetry.samsungcloudsolution.com",
            "tracking.miui.com",
            "fake-bank-scam.example",
            "slot888-gamble.example",
            "scb.co.th", // intentionally included to verify whitelist filtering
        ];
        for d in sample_domains {
            if is_whitelisted(d, &whitelist) {
                whitelisted_skipped += 1;
            } else if is_valid_domain(d) {
                unique_domains.insert(d.to_string());
            }
        }
        feed_stats.push(FeedStat {
            name: "Offline Sample Feed".to_string(),
            category: "sample".to_string(),
            domains_parsed: sample_domains.len(),
            status: "ok (offline-sample)".to_string(),
            elapsed_ms: 0,
        });
    } else {
        let enabled_feeds: Vec<&FeedEntry> = cfg.feeds.iter().filter(|f| f.enabled).collect();
        println!(
            "[HomeShield] Fetching {} enabled threat intelligence feeds concurrently...",
            enabled_feeds.len()
        );

        let results: Vec<(FeedStat, Vec<String>)> = std::thread::scope(|s| {
            let handles: Vec<_> = enabled_feeds
                .iter()
                .map(|entry| {
                    let timeout = args.timeout;
                    s.spawn(move || fetch_feed(entry, timeout))
                })
                .collect();

            handles
                .into_iter()
                .map(|h| h.join().expect("feed worker panicked"))
                .collect()
        });

        for (stat, domains) in results {
            println!(
                "  - {:<36} | {:>7} domains | {:>5} ms | {}",
                stat.name, stat.domains_parsed, stat.elapsed_ms, stat.status
            );
            for d in domains {
                if is_whitelisted(&d, &whitelist) {
                    whitelisted_skipped += 1;
                } else {
                    unique_domains.insert(d);
                }
            }
            feed_stats.push(stat);
        }
    }

    // Inject Canary Domains (anti-DoH / anti-Private-Relay bypass)
    for canary in &cfg.settings.canary_domains {
        let c = canary.trim().to_ascii_lowercase();
        if is_valid_domain(&c) && !is_whitelisted(&c, &whitelist) {
            unique_domains.insert(c);
        }
    }

    let mut sorted: Vec<String> = unique_domains.into_iter().collect();
    sorted.sort_unstable();

    if let Some(parent) = args.output.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = args.meta.parent() {
        fs::create_dir_all(parent)?;
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Stream write hosts.txt with 128 KB buffer and compute FNV-1a simultaneously
    let out_file = File::create(&args.output)?;
    let mut writer = BufWriter::with_capacity(STREAM_BUF_SIZE, out_file);
    let mut hasher = Fnv1a64::new();

    let header = format!(
        "# HomeShield Compiled Blocklist\n# Generated: {}\n# Total Domains: {}\n127.0.0.1 localhost\n::1 localhost\n",
        now_unix,
        sorted.len()
    );
    writer.write_all(header.as_bytes())?;
    hasher.update(header.as_bytes());

    let mut line_buf = String::with_capacity(128);
    for domain in &sorted {
        line_buf.clear();
        line_buf.push_str(&cfg.settings.sinkhole_ipv4);
        line_buf.push(' ');
        line_buf.push_str(domain);
        line_buf.push('\n');
        writer.write_all(line_buf.as_bytes())?;
        hasher.update(line_buf.as_bytes());

        if args.dual_stack {
            line_buf.clear();
            line_buf.push_str(&cfg.settings.sinkhole_ipv6);
            line_buf.push(' ');
            line_buf.push_str(domain);
            line_buf.push('\n');
            writer.write_all(line_buf.as_bytes())?;
            hasher.update(line_buf.as_bytes());
        }
    }
    writer.flush()?;

    let checksum_hex = hasher.finish_hex();

    // Write sidecar files (.fnv1a and .count) for O(1) Cache-Aside reads on router
    let mut fnv_path = args.output.clone();
    fnv_path.set_extension("fnv1a");
    fs::write(&fnv_path, format!("{checksum_hex}\n"))?;

    let mut count_path = args.output.clone();
    count_path.set_extension("count");
    fs::write(&count_path, format!("{}\n", sorted.len()))?;

    let meta = BuildMeta {
        generated_unix: now_unix,
        total_domains: sorted.len(),
        whitelisted_skipped,
        fnv1a_64: checksum_hex.clone(),
        dual_stack: args.dual_stack,
        feeds: feed_stats,
    };
    fs::write(&args.meta, serde_json::to_string_pretty(&meta)?)?;

    println!(
        "[HomeShield] Done in {:.2}s -> {} unique domains (whitelisted skipped: {}, FNV-1a: {})",
        start_total.elapsed().as_secs_f64(),
        sorted.len(),
        whitelisted_skipped,
        checksum_hex
    );
    Ok(())
}
