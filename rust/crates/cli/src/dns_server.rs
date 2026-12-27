use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::net::UdpSocket;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Load blocked domains from a compiled hosts.txt file (`0.0.0.0 domain`).
pub fn load_hosts_set(path: &Path) -> io::Result<HashSet<String>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut set = HashSet::with_capacity(65_536);
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("0.0.0.0 ") {
            let domain = rest.trim().to_ascii_lowercase();
            if !domain.is_empty() {
                set.insert(domain);
            }
        }
    }
    Ok(set)
}

/// Check whether `domain` or any of its parent domains is in `blocked`.
pub fn is_blocked(domain: &str, blocked: &HashSet<String>) -> bool {
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    if blocked.contains(&lower) {
        return true;
    }
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if blocked.contains(rest) {
            return true;
        }
    }
    false
}

/// Parse QNAME, QTYPE, and end-of-question offset from a DNS query packet (RFC 1035).
fn parse_dns_question(packet: &[u8]) -> Option<(String, u16, usize)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < packet.len() {
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let question_end = pos + 4;
    Some((labels.join("."), qtype, question_end))
}

/// Build a Zero-Hop sinkhole DNS response (`0.0.0.0` for A, `::` for AAAA).
fn build_sinkhole_response(query: &[u8], question_end: usize, qtype: u16) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end + 32);
    // Copy Transaction ID
    resp.extend_from_slice(&query[0..2]);
    // Flags: QR=1, Opcode=0, AA=1, TC=0, RD=query.RD, RA=1, RCODE=0
    let rd = query[2] & 0x01;
    resp.push(0x84 | rd);
    resp.push(0x80);
    // QDCOUNT = 1
    resp.extend_from_slice(&1u16.to_be_bytes());

    let (ancount, rdata): (u16, &[u8]) = match qtype {
        1 => (1, &[0, 0, 0, 0]),                              // A -> 0.0.0.0
        28 => (1, &[0u8; 16]),                                // AAAA -> ::
        _ => (0, &[]),                                        // NODATA
    };

    // ANCOUNT, NSCOUNT=0, ARCOUNT=0
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());

    // Copy original Question section
    resp.extend_from_slice(&query[12..question_end]);

    if ancount == 1 {
        // Pointer to QNAME at offset 12 (0xC00C)
        resp.extend_from_slice(&[0xC0, 0x0C]);
        // TYPE (A or AAAA), CLASS IN (1)
        resp.extend_from_slice(&qtype.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        // TTL = 60 seconds
        resp.extend_from_slice(&60u32.to_be_bytes());
        // RDLENGTH + RDATA
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(rdata);
    }

    resp
}

fn serve_udp_loop(
    socket: UdpSocket,
    upstream: String,
    blocked: Arc<HashSet<String>>,
    max_queries: Option<usize>,
) {
    let mut buf = [0u8; 2048];
    let mut handled = 0usize;

    loop {
        let (len, src) = match socket.recv_from(&mut buf) {
            Ok(res) => res,
            Err(e) => {
                // On Windows, ICMP Port Unreachable can trigger WSAECONNRESET (10054) on UDP recv_from.
                // Continue serving instead of terminating the DNS listener.
                eprintln!("[WARN]    recv_from error (continuing): {}", e);
                continue;
            }
        };
        let start = Instant::now();
        let query = &buf[..len];

        if let Some((qname, qtype, qend)) = parse_dns_question(query) {
            if is_blocked(&qname, &blocked) {
                let resp = build_sinkhole_response(query, qend, qtype);
                let _ = socket.send_to(&resp, src);
                println!(
                    "[BLOCKED] {:<40} (type={:<2}) -> 0.0.0.0 ({} us)",
                    qname,
                    qtype,
                    start.elapsed().as_micros()
                );
            } else {
                // Forward to upstream IPv4 DNS
                match UdpSocket::bind("0.0.0.0:0") {
                    Ok(fwd) => {
                        let _ = fwd.set_read_timeout(Some(Duration::from_secs(3)));
                        if fwd.send_to(query, &upstream).is_ok() {
                            let mut up_buf = [0u8; 2048];
                            match fwd.recv(&mut up_buf) {
                                Ok(up_len) => {
                                    let _ = socket.send_to(&up_buf[..up_len], src);
                                    println!(
                                        "[ALLOWED] {:<40} (type={:<2}) -> upstream ({} ms)",
                                        qname,
                                        qtype,
                                        start.elapsed().as_millis()
                                    );
                                }
                                Err(e) => {
                                    eprintln!("[ERROR]   upstream timeout for {}: {}", qname, e);
                                }
                            }
                        }
                    }
                    Err(e) => eprintln!("[ERROR]   upstream bind failed: {}", e),
                }
            }
        }

        handled += 1;
        if let Some(limit) = max_queries {
            if handled >= limit {
                break;
            }
        }
    }
}

/// Start a local UDP DNS sinkhole server for testing HomeShield on any OS.
pub fn run_local_dns_server(
    bind_addr: &str,
    bind_v6: Option<&str>,
    upstream: &str,
    hosts_path: &Path,
    max_queries: Option<usize>,
) -> io::Result<()> {
    let blocked = Arc::new(load_hosts_set(hosts_path)?);
    let socket = UdpSocket::bind(bind_addr)?;
    println!(
        "[HomeShield DNS Tester] Listening on udp://{} ({} blocked domains, upstream={})",
        bind_addr,
        blocked.len(),
        upstream
    );

    if let Some(v6_addr) = bind_v6 {
        match UdpSocket::bind(v6_addr) {
            Ok(v6_sock) => {
                println!("[HomeShield DNS Tester] Also listening on udp://{}", v6_addr);
                let up_v6 = upstream.to_string();
                let blk_v6 = Arc::clone(&blocked);
                thread::spawn(move || serve_udp_loop(v6_sock, up_v6, blk_v6, max_queries));
            }
            Err(e) => {
                eprintln!("[WARN]    Could not bind IPv6 {}: {}", v6_addr, e);
            }
        }
    }

    println!("  Test with: nslookup -port=<port> doubleclick.net 127.0.0.1");
    serve_udp_loop(socket, upstream.to_string(), blocked, max_queries);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sinkhole_packet_roundtrip() {
        // Minimal DNS query for "ads.test" (type A)
        let query: Vec<u8> = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Flags (RD=1)
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN/NS/AR=0
            3, b'a', b'd', b's', 4, b't', b'e', b's', b't', 0, // QNAME
            0x00, 0x01, // QTYPE=A
            0x00, 0x01, // QCLASS=IN
        ];
        let (qname, qtype, qend) = parse_dns_question(&query).unwrap();
        assert_eq!(qname, "ads.test");
        assert_eq!(qtype, 1);
        assert_eq!(qend, query.len());

        let resp = build_sinkhole_response(&query, qend, qtype);
        assert_eq!(&resp[0..2], &[0x12, 0x34]); // same ID
        assert_eq!(&resp[6..8], &[0x00, 0x01]); // ANCOUNT=1
        assert_eq!(&resp[resp.len() - 4..], &[0, 0, 0, 0]); // 0.0.0.0
    }
}
