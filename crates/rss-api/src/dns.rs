//! Minimal bounded DNS TXT resolver used for domain ownership verification.
//!
//! Verification uses the system resolver (or an explicitly configured DNS
//! server for private deployments/tests) and sends one UDP query for the exact
//! `_rss-verification.<domain>` TXT record. Responses are bounded, validated
//! for ID/question match and parsed defensively.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use rss_core::error::{Result, RssError};
use tokio::net::UdpSocket;

const DNS_TYPE_TXT: u16 = 16;
const DNS_CLASS_IN: u16 = 1;
const MAX_RESPONSE_BYTES: usize = 4096;
const MAX_RECORDS: usize = 64;
const MAX_TXT_CHARS: usize = 2048;

/// Resolve TXT records for `name` using `server` (or `/etc/resolv.conf`).
pub async fn resolve_txt(
    name: &str,
    server: Option<SocketAddr>,
    timeout_seconds: u64,
) -> Result<Vec<String>> {
    let normalized = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 253 {
        return Err(RssError::InvalidInput("invalid DNS name".into()));
    }
    let server = match server {
        Some(server) => server,
        None => system_resolver()?,
    };
    let id: u16 = uuid::Uuid::new_v4().as_u128() as u16;
    let query = build_query(id, &normalized)?;
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|_| RssError::Network("could not bind DNS UDP socket".into()))?;
    socket
        .connect(server)
        .await
        .map_err(|_| RssError::Network("could not connect DNS UDP socket".into()))?;
    socket
        .send(&query)
        .await
        .map_err(|_| RssError::Network("could not send DNS query".into()))?;
    let mut buffer = [0u8; MAX_RESPONSE_BYTES];
    let received = tokio::time::timeout(
        Duration::from_secs(timeout_seconds.clamp(1, 30)),
        socket.recv(&mut buffer),
    )
    .await
    .map_err(|_| RssError::Timeout("DNS verification query timed out".into()))?
    .map_err(|_| RssError::Network("DNS verification query failed".into()))?;
    parse_response(id, &normalized, &buffer[..received])
}

fn system_resolver() -> Result<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf")
        .map_err(|_| RssError::Config("system DNS resolver configuration is unavailable".into()))?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Ok(ip) = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .parse::<IpAddr>()
            {
                return Ok(SocketAddr::new(ip, 53));
            }
        }
    }
    Err(RssError::Config(
        "no DNS nameserver was found for domain verification".into(),
    ))
}

fn build_query(id: u16, name: &str) -> Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(RssError::InvalidInput("invalid DNS label".into()));
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&DNS_TYPE_TXT.to_be_bytes());
    packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(packet)
}

fn parse_response(id: u16, query_name: &str, packet: &[u8]) -> Result<Vec<String>> {
    if packet.len() < 12 {
        return Err(RssError::Network("DNS response was truncated".into()));
    }
    if u16::from_be_bytes([packet[0], packet[1]]) != id {
        return Err(RssError::Network(
            "DNS response id did not match the query".into(),
        ));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(RssError::Network("DNS response was not a reply".into()));
    }
    let rcode = flags & 0x000f;
    if rcode == 3 {
        // NXDOMAIN: no record exists, not a transport error.
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(RssError::Network(format!(
            "DNS resolver returned error code {rcode}"
        )));
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let ancount = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    if qdcount > 4 || ancount > MAX_RECORDS {
        return Err(RssError::Network(
            "DNS response exceeded record limits".into(),
        ));
    }
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (question_name, next) = decode_name(packet, offset)?;
        offset = next;
        if offset + 4 > packet.len() {
            return Err(RssError::Network("DNS question was truncated".into()));
        }
        let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        offset += 4;
        if qtype != DNS_TYPE_TXT
            || qclass != DNS_CLASS_IN
            || !query_name.eq_ignore_ascii_case(&question_name)
        {
            return Err(RssError::Network(
                "DNS response question did not match the TXT query".into(),
            ));
        }
    }
    let mut records = Vec::new();
    let mut total_chars = 0usize;
    for _ in 0..ancount {
        let (answer_name, next) = decode_name(packet, offset)?;
        offset = next;
        if offset + 10 > packet.len() {
            return Err(RssError::Network("DNS answer was truncated".into()));
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = usize::from(u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]));
        offset += 10;
        if offset + rdlength > packet.len() {
            return Err(RssError::Network("DNS answer data was truncated".into()));
        }
        let rdata = &packet[offset..offset + rdlength];
        offset += rdlength;
        if rtype == DNS_TYPE_TXT && rclass == DNS_CLASS_IN {
            let for_query = answer_name.eq_ignore_ascii_case(query_name)
                || query_name.ends_with(&format!(".{}", answer_name))
                || answer_name.ends_with(&format!(".{query_name}"));
            if answer_name.is_empty() || !for_query {
                // Ignore unrelated records; only TXT records belonging to the
                // verified query name are accepted.
                continue;
            }
            let value = parse_txt_rdata(rdata)?;
            total_chars = total_chars.saturating_add(value.chars().count());
            if total_chars > MAX_TXT_CHARS {
                return Err(RssError::Network(
                    "DNS TXT response exceeded the character limit".into(),
                ));
            }
            records.push(value);
        }
    }
    Ok(records)
}

fn parse_txt_rdata(rdata: &[u8]) -> Result<String> {
    let mut output = String::new();
    let mut offset = 0usize;
    while offset < rdata.len() {
        let len = usize::from(rdata[offset]);
        offset += 1;
        if offset + len > rdata.len() {
            return Err(RssError::Network("DNS TXT record was malformed".into()));
        }
        let text = std::str::from_utf8(&rdata[offset..offset + len])
            .map_err(|_| RssError::Network("DNS TXT record was not valid UTF-8".into()))?;
        output.push_str(text);
        offset += len;
    }
    Ok(output)
}

fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut offset = start;
    let mut next_offset = None;
    let mut jumps = 0usize;
    loop {
        if offset >= packet.len() {
            return Err(RssError::Network("DNS name was truncated".into()));
        }
        let length = packet[offset];
        if length == 0 {
            offset += 1;
            break;
        }
        if length & 0xC0 == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(RssError::Network("DNS name pointer was truncated".into()));
            }
            let pointer = usize::from(u16::from_be_bytes([
                packet[offset] & 0x3F,
                packet[offset + 1],
            ]));
            if next_offset.is_none() {
                next_offset = Some(offset + 2);
            }
            jumps += 1;
            if jumps > 16 || pointer >= packet.len() {
                return Err(RssError::Network("DNS name pointer was invalid".into()));
            }
            offset = pointer;
            continue;
        }
        if length & 0xC0 != 0 {
            return Err(RssError::Network("DNS label type was invalid".into()));
        }
        let len = usize::from(length);
        offset += 1;
        if offset + len > packet.len() {
            return Err(RssError::Network("DNS label was truncated".into()));
        }
        let label = std::str::from_utf8(&packet[offset..offset + len])
            .map_err(|_| RssError::Network("DNS label was not valid UTF-8".into()))?;
        labels.push(label.to_string());
        offset += len;
        if labels.len() > 128 {
            return Err(RssError::Network("DNS name was too long".into()));
        }
    }
    Ok((labels.join("."), next_offset.unwrap_or(offset)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_encodes_txt_question() {
        let query = build_query(0x1234, "_rss-verification.example.test").unwrap();
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert_eq!(&query[2..4], &[0x01, 0x00]);
        assert_eq!(&query[4..6], &[0x00, 0x01]);
        assert!(query.windows(1).any(|w| w == [16]));
        assert_eq!(
            build_query(1, "bad..name").unwrap_err().category(),
            rss_core::ErrorCategory::InvalidInput
        );
    }

    #[test]
    fn parse_response_reads_txt_and_handles_nxdomain() {
        let id = 0x1234u16;
        let name = "_rss-verification.example.test";
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&16u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&0xc00cu16.to_be_bytes()); // pointer to question name
        packet.extend_from_slice(&16u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        let txt = b"rss-domain-verification=abc";
        packet.extend_from_slice(&(txt.len() as u16 + 1).to_be_bytes());
        packet.push(txt.len() as u8);
        packet.extend_from_slice(txt);
        let records = parse_response(id, name, &packet).unwrap();
        assert_eq!(records, vec!["rss-domain-verification=abc"]);

        let mut nx = packet.clone();
        nx[3] = 0x83; // NXDOMAIN rcode 3 with response flag
        assert!(parse_response(id, name, &nx).unwrap().is_empty());
        assert!(parse_response(0x9999, name, &packet).is_err());
    }
}
