mod dns_server;

use clap::{Parser, Subcommand};
use dns_server::{is_blocked, load_hosts_set, run_local_dns_server};
use homeshield_core::fnv1a::hash_file;
use homeshield_core::parser::{is_whitelisted, load_whitelist};
use std::fs;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "homeshield-cli",
    about = "HomeShield Management CLI & Local DNS Sinkhole Tester"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Show current HomeShield protection status and O(1) domain count
    Status {
        #[arg(long, default_value = "dist/hosts.txt")]
        hosts: PathBuf,
        #[arg(long, default_value = "dist")]
        state_dir: PathBuf,
    },

    /// Toggle protection between ACTIVE and PAUSED (Level 1 Soft-Rollback)
    Toggle {
        #[arg(long, default_value = "dist")]
        state_dir: PathBuf,
    },

    /// Manage whitelist.txt entries
    Whitelist {
        #[command(subcommand)]
        action: WhitelistAction,
        #[arg(long, default_value = "config/whitelist.txt")]
        file: PathBuf,
    },

    /// Check if a domain is BLOCKED, WHITELISTED, or ALLOWED
    Check {
        domain: String,
        #[arg(long, default_value = "dist/hosts.txt")]
        hosts: PathBuf,
        #[arg(long, default_value = "config/whitelist.txt")]
        whitelist: PathBuf,
    },

    /// Start local UDP DNS Sinkhole Simulator to test blocking on Windows/Mac/Linux
    DnsTest {
        #[arg(long, default_value = "127.0.0.1:5353")]
        bind: String,
        #[arg(long)]
        bind_v6: Option<String>,
        #[arg(long, default_value = "1.1.1.1:53")]
        upstream: String,
        #[arg(long, default_value = "dist/hosts.txt")]
        hosts: PathBuf,
        #[arg(long)]
        max_queries: Option<usize>,
    },

    /// Print router deployment & rollback commands for a target gateway IP
    DeployPlan {
        #[arg(long, default_value = "192.168.1.1")]
        ip: String,
        #[arg(long, default_value = "auto")]
        engine: String,
    },
}

#[derive(Subcommand, Debug)]
enum WhitelistAction {
    List,
    Add { domain: String },
    Remove { domain: String },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Status { hosts, state_dir } => {
            let paused = state_dir.join("homeshield.paused").exists();
            let count_path = hosts.with_extension("count");
            let count = fs::read_to_string(&count_path)
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let checksum = if hosts.exists() {
                format!("{:016x}", hash_file(&hosts)?)
            } else {
                "N/A (not built yet)".to_string()
            };
            println!("STATUS: {}", if paused { "PAUSED" } else { "ACTIVE" });
            println!("BLOCKED_DOMAINS: {}", count);
            println!("HOSTS_FILE: {}", hosts.display());
            println!("FNV1A_64: {}", checksum);
        }

        Commands::Toggle { state_dir } => {
            fs::create_dir_all(&state_dir)?;
            let paused_flag = state_dir.join("homeshield.paused");
            if paused_flag.exists() {
                fs::remove_file(&paused_flag)?;
                println!("STATUS: ACTIVE (protection resumed)");
            } else {
                fs::write(&paused_flag, "paused\n")?;
                println!("STATUS: PAUSED (Level 1 Soft-Rollback active)");
            }
        }

        Commands::Whitelist { action, file } => match action {
            WhitelistAction::List => {
                let wl = load_whitelist(&file)?;
                let mut items: Vec<_> = wl.into_iter().collect();
                items.sort();
                println!("Whitelisted domains ({}):", items.len());
                for d in items {
                    println!("  - {}", d);
                }
            }
            WhitelistAction::Add { domain } => {
                let norm = domain.trim().to_ascii_lowercase();
                let mut content = fs::read_to_string(&file).unwrap_or_default();
                let existing = load_whitelist(&file)?;
                if existing.contains(&norm) {
                    println!("Already whitelisted: {}", norm);
                } else {
                    if !content.ends_with('\n') && !content.is_empty() {
                        content.push('\n');
                    }
                    content.push_str(&norm);
                    content.push('\n');
                    fs::write(&file, content)?;
                    println!("Added to whitelist: {}", norm);
                }
            }
            WhitelistAction::Remove { domain } => {
                let norm = domain.trim().to_ascii_lowercase();
                let content = fs::read_to_string(&file).unwrap_or_default();
                let filtered: Vec<&str> = content
                    .lines()
                    .filter(|l| l.split('#').next().unwrap_or("").trim().to_ascii_lowercase() != norm)
                    .collect();
                fs::write(&file, format!("{}\n", filtered.join("\n")))?;
                println!("Removed from whitelist: {}", norm);
            }
        },

        Commands::Check {
            domain,
            hosts,
            whitelist,
        } => {
            let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let wl = load_whitelist(&whitelist)?;
            if is_whitelisted(&norm, &wl) {
                println!("RESULT: WHITELISTED ({})", norm);
                return Ok(());
            }
            let blocked = load_hosts_set(&hosts)?;
            if is_blocked(&norm, &blocked) {
                println!("RESULT: BLOCKED -> 0.0.0.0 ({})", norm);
            } else {
                println!("RESULT: ALLOWED ({})", norm);
            }
        }

        Commands::DnsTest {
            bind,
            bind_v6,
            upstream,
            hosts,
            max_queries,
        } => {
            run_local_dns_server(&bind, bind_v6.as_deref(), &upstream, &hosts, max_queries)?;
        }

        Commands::DeployPlan { ip, engine } => {
            println!("=== HomeShield Router Deployment Plan ===");
            println!("Target Gateway : {}", ip);
            println!("Selected Engine: {}", engine);
            println!();
            println!("1) Cross-compile Rust daemon for ARMv7 router (optional):");
            println!("   rustup target add armv7-unknown-linux-musleabihf");
            println!("   cargo build --release --manifest-path rust/Cargo.toml -p homeshield-daemon --target armv7-unknown-linux-musleabihf");
            println!();
            println!("2) Copy router scripts (and optional daemon binary) to {}:/userconfig/:", ip);
            println!("   scp router/homeshield.sh router/watchdog.sh router/rollback.sh root@{}:/userconfig/", ip);
            println!();
            println!("3) Activate protection on router:");
            println!("   ssh root@{} 'chmod +x /userconfig/*.sh && /userconfig/homeshield.sh sync && /userconfig/watchdog.sh &'", ip);
            println!();
            println!("4) Emergency Rollback:");
            println!("   Level 1 (Soft-Pause) : ssh root@{} '/userconfig/rollback.sh level1'", ip);
            println!("   Level 2 (Shell Mode) : ssh root@{} '/userconfig/rollback.sh level2'", ip);
            println!("   Level 3 (Uninstall)  : ssh root@{} '/userconfig/rollback.sh level3'", ip);
        }
    }

    Ok(())
}
