use crate::config::FeedFormat;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

/// Validate whether a normalized lowercase string is a valid DNS hostname
/// suitable for sinkholing (excludes IPs, localhost, wildcards, and malformed labels).
pub fn is_valid_domain(domain: &str) -> bool {
    if domain.len() < 3 || domain.len() > 253 {
        return false;
    }
    if !domain.contains('.') {
        return false;
    }
    if domain == "localhost"
        || domain == "localhost.localdomain"
        || domain == "broadcasthost"
        || domain.ends_with(".local")
        || domain.ends_with(".localhost")
    {
        return false;
    }
    // Reject IPv4 literals (all labels numeric)
    if domain.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

/// Extract a normalized domain from a single line according to its feed format.
pub fn parse_line(raw_line: &str, format: FeedFormat) -> Option<String> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with("//") {
        return None;
    }

    // Strip inline comments
    let line = line.split('#').next()?.trim();
    if line.is_empty() {
        return None;
    }

    let candidate = match format {
        FeedFormat::Hosts => {
            let mut parts = line.split_whitespace();
            let first = parts.next()?;
            match first {
                "0.0.0.0" | "127.0.0.1" | "::" | "::1" => parts.next()?,
                _ => first,
            }
        }
        FeedFormat::Domains => line.split_whitespace().next()?,
        FeedFormat::Adblock => {
            // Accept `||example.com^` or `||example.com^$third-party` (ignore exception `@@`)
            if line.starts_with("@@") {
                return None;
            }
            if let Some(rest) = line.strip_prefix("||") {
                let dom = rest.split(['^', '/', '$']).next()?;
                if dom.contains('*') {
                    return None;
                }
                dom
            } else {
                // Fallback for plain domain lines inside adblock files
                if line.contains('/') || line.contains('$') || line.contains('*') || line.contains('#') {
                    return None;
                }
                line
            }
        }
    };

    let normalized = candidate.trim_end_matches('.').to_ascii_lowercase();
    if is_valid_domain(&normalized) {
        Some(normalized)
    } else {
        None
    }
}

/// Load whitelist domains from a newline-separated file.
pub fn load_whitelist(path: &Path) -> io::Result<HashSet<String>> {
    let mut set = HashSet::new();
    if !path.exists() {
        return Ok(set);
    }
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.split('#').next().unwrap_or("").trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            set.insert(trimmed.trim_end_matches('.').to_string());
        }
    }
    Ok(set)
}

/// Returns true if `domain` matches an entry in `whitelist` directly or as a subdomain.
pub fn is_whitelisted(domain: &str, whitelist: &HashSet<String>) -> bool {
    if whitelist.contains(domain) {
        return true;
    }
    let mut rest = domain;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if whitelist.contains(rest) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_various_formats() {
        assert_eq!(
            parse_line("0.0.0.0 ads.example.com # comment", FeedFormat::Hosts),
            Some("ads.example.com".to_string())
        );
        assert_eq!(
            parse_line("TRACKER.TEST.NET", FeedFormat::Domains),
            Some("tracker.test.net".to_string())
        );
        assert_eq!(
            parse_line("||scam-bank.co.th^", FeedFormat::Adblock),
            Some("scam-bank.co.th".to_string())
        );
        assert_eq!(parse_line("@@||safe.com^", FeedFormat::Adblock), None);
        assert_eq!(parse_line("0.0.0.0 localhost", FeedFormat::Hosts), None);
        assert_eq!(parse_line("192.168.1.1", FeedFormat::Domains), None);
    }

    #[test]
    fn whitelist_subdomain_matching() {
        let mut wl = HashSet::new();
        wl.insert("scb.co.th".to_string());
        assert!(is_whitelisted("scb.co.th", &wl));
        assert!(is_whitelisted("www.scb.co.th", &wl));
        assert!(is_whitelisted("api.easy.scb.co.th", &wl));
        assert!(!is_whitelisted("evilscb.co.th", &wl));
    }
}
