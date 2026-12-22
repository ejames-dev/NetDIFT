//! Upstream forwarding for DNS queries the guard has already allowed.
//!
//! Queries are rebuilt rather than relayed: only the name, type, and class leave the
//! gateway, so header bits, EDNS options, and trailing bytes cannot carry data past the
//! entropy check. Responses are cut down to the answer the client asked for.

use crate::proxy::is_disallowed_external_ip;
use rand::rngs::OsRng;
use rand::RngCore;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const HEADER_LEN: usize = 12;
const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_AAAA: u16 = 28;
const TYPE_DNAME: u16 = 39;
const TYPE_OPT: u16 = 41;
const CLASS_IN: u16 = 1;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_SERVFAIL: u8 = 2;

/// Largest UDP response that avoids IP fragmentation (DNS Flag Day 2020).
const EDNS_UDP_SIZE: u16 = 1232;
const CLASSIC_UDP_SIZE: usize = 512;
const MAX_RESPONSE_LEN: usize = 4096;
/// Below the 5-second default of common stub resolvers, so clients see `SERVFAIL`
/// instead of timing out themselves.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_IN_FLIGHT: usize = 256;
const WARN_INTERVAL: Duration = Duration::from_secs(60);

/// A, NS, CNAME, SOA, PTR, MX, AAAA, SRV. Free-text types such as TXT are left out because
/// their answers would reach the agent without raising its taint, and HTTPS/SVCB because
/// their address hints would bypass the private-address check.
const FORWARDABLE_QTYPES: [u16; 8] = [TYPE_A, 2, TYPE_CNAME, TYPE_SOA, 12, 15, TYPE_AAAA, 33];

/// Parse an upstream resolver as `ip:port` or a bare IP address (port 53).
pub(crate) fn parse_upstream(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    let addr = trimmed
        .parse::<SocketAddr>()
        .or_else(|_| trimmed.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| format!("{raw:?} is not an IP address or ip:port"))?;
    let ip = addr.ip().to_canonical();
    if addr.port() == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
    {
        return Err(format!("{raw:?} is not a usable resolver address"));
    }
    Ok(addr)
}

/// Whether `upstream` would send forwarded queries straight back to the guard.
pub(crate) fn is_forwarding_loop(listen: SocketAddr, upstream: SocketAddr) -> bool {
    let (l, u) = (listen.ip().to_canonical(), upstream.ip().to_canonical());
    listen.port() == upstream.port() && (l == u || (l.is_unspecified() && u.is_loopback()))
}

/// Whether a query is a standard `IN` lookup of a type the guard forwards.
pub(crate) fn is_forwardable(packet: &[u8], qtype: u16, qclass: u16) -> bool {
    let opcode = packet.get(2).map_or(0, |b| b & 0x78);
    opcode == 0 && qclass == CLASS_IN && FORWARDABLE_QTYPES.contains(&qtype)
}

#[derive(Debug, PartialEq)]
pub(crate) enum ForwardError {
    /// The answer maps an external name to a private, loopback, or metadata address.
    Rebinding(IpAddr),
    Upstream(String),
}

pub(crate) struct Forwarder {
    upstream: SocketAddr,
    timeout: Duration,
    in_flight: AtomicUsize,
    last_warning: Mutex<Option<Instant>>,
}

/// Holds one of the [`MAX_IN_FLIGHT`] forwarding slots until dropped.
pub(crate) struct ForwardSlot(Arc<Forwarder>);

impl Drop for ForwardSlot {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Forwarder {
    pub(crate) fn new(upstream: SocketAddr) -> Self {
        Self {
            upstream,
            timeout: UPSTREAM_TIMEOUT,
            in_flight: AtomicUsize::new(0),
            last_warning: Mutex::new(None),
        }
    }

    pub(crate) fn acquire(self: &Arc<Self>) -> Option<ForwardSlot> {
        let running = self.in_flight.fetch_add(1, Ordering::AcqRel);
        let slot = ForwardSlot(Arc::clone(self));
        (running < MAX_IN_FLIGHT).then_some(slot)
    }

    /// Print an upstream problem, at most once per [`WARN_INTERVAL`].
    pub(crate) fn warn(&self, problem: &str) {
        let mut last = self.last_warning.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_none_or(|at| at.elapsed() >= WARN_INTERVAL) {
            *last = Some(Instant::now());
            eprintln!("warning: DNS upstream {}: {problem}", self.upstream);
        }
    }

    /// Resolve `client_query`, whose question ends at `question_end`, and return the
    /// response to send to the client.
    pub(crate) fn resolve(
        &self,
        client_query: &[u8],
        question_end: usize,
        block_private_ips: bool,
    ) -> Result<Vec<u8>, ForwardError> {
        let mut id = [0u8; 2];
        OsRng.fill_bytes(&mut id);
        let query = build_upstream_query(id, client_query, question_end);
        let reply = self.exchange(&query, question_end).map_err(|problem| {
            self.warn(&problem);
            ForwardError::Upstream(problem)
        })?;

        let rcode = reply[3] & 0x0F;
        if rcode != 0 && rcode != RCODE_NXDOMAIN {
            let problem = format!("answered RCODE={rcode}");
            // SERVFAIL is routine for broken domains; other codes suggest a misconfiguration.
            if rcode != RCODE_SERVFAIL {
                self.warn(&problem);
            }
            return Err(ForwardError::Upstream(problem));
        }
        build_client_response(&reply, client_query, question_end, block_private_ips)
    }

    fn exchange(&self, query: &[u8], question_end: usize) -> Result<Vec<u8>, String> {
        let bind: SocketAddr = if self.upstream.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        // A fresh socket per query gives each one its own source port, and connecting it
        // makes the OS drop packets from any other address.
        let socket = UdpSocket::bind(bind).map_err(|e| format!("bind: {e}"))?;
        socket
            .connect(self.upstream)
            .map_err(|e| format!("connect: {e}"))?;
        socket.send(query).map_err(|e| format!("send: {e}"))?;

        let deadline = Instant::now() + self.timeout;
        let mut buf = [0u8; MAX_RESPONSE_LEN];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("timed out".to_string());
            }
            socket
                .set_read_timeout(Some(remaining))
                .map_err(|e| format!("set timeout: {e}"))?;
            match socket.recv(&mut buf) {
                Ok(n) if answers_query(&buf[..n], query, question_end) => {
                    return Ok(buf[..n].to_vec());
                }
                Ok(_) => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(format!("receive: {e}")),
            }
        }
    }
}

fn u16_at(msg: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]))
}

fn build_upstream_query(id: [u8; 2], client_query: &[u8], question_end: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end + 11);
    out.extend_from_slice(&id);
    out.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]); // QDCOUNT=1, ARCOUNT=1 (OPT)

    // Letter case is normalized because it could carry one bit per letter. Label length
    // bytes are at most 63, below 'A', so they are unaffected.
    let name_end = question_end - 4;
    out.extend(
        client_query[HEADER_LEN..name_end]
            .iter()
            .map(u8::to_ascii_lowercase),
    );
    out.extend_from_slice(&client_query[name_end..question_end]);
    push_opt(&mut out);
    out
}

/// Append an EDNS OPT record advertising [`EDNS_UDP_SIZE`].
fn push_opt(out: &mut Vec<u8>) {
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
    out.extend_from_slice(&[0; 6]);
}

/// Whether `reply` is a response to exactly the transaction and question in `query`.
fn answers_query(reply: &[u8], query: &[u8], question_end: usize) -> bool {
    reply.len() >= question_end
        && reply[..2] == query[..2]
        && reply[2] & 0xF8 == 0x80 // QR=1, OPCODE=0
        && u16_at(reply, 4) == Some(1)
        && reply[HEADER_LEN..question_end]
            .eq_ignore_ascii_case(&query[HEADER_LEN..question_end])
}

/// UDP payload size the client advertised through EDNS, or `None` without EDNS.
fn client_edns_size(query: &[u8], question_end: usize) -> Option<usize> {
    let no_records_before = u16_at(query, 6)? == 0 && u16_at(query, 8)? == 0;
    if !no_records_before
        || u16_at(query, 10)? == 0
        || *query.get(question_end)? != 0
        || u16_at(query, question_end + 1)? != TYPE_OPT
    {
        return None;
    }
    let size = usize::from(u16_at(query, question_end + 3)?);
    Some(size.clamp(CLASSIC_UDP_SIZE, usize::from(EDNS_UDP_SIZE)))
}

struct Record<'a> {
    rtype: u16,
    class: u16,
    rdata: &'a [u8],
    end: usize,
}

fn read_record(msg: &[u8], start: usize) -> Option<Record<'_>> {
    let mut pos = start;
    loop {
        let b = *msg.get(pos)?;
        match b & 0xC0 {
            0x00 if b == 0 => {
                pos += 1;
                break;
            }
            0x00 => pos += 1 + usize::from(b),
            0xC0 => {
                let target = usize::from(u16_at(msg, pos)? & 0x3FFF);
                if target >= pos {
                    return None;
                }
                pos += 2;
                break;
            }
            _ => return None,
        }
    }
    let rdata_start = pos + 10;
    let end = rdata_start + usize::from(u16_at(msg, pos + 8)?);
    Some(Record {
        rtype: u16_at(msg, pos)?,
        class: u16_at(msg, pos + 2)?,
        rdata: msg.get(rdata_start..end)?,
        end,
    })
}

fn address_of(record: &Record<'_>) -> Result<Option<IpAddr>, ForwardError> {
    let malformed = |_| ForwardError::Upstream("malformed address record".to_string());
    match record.rtype {
        TYPE_A => <[u8; 4]>::try_from(record.rdata)
            .map(|b| Some(IpAddr::from(b)))
            .map_err(malformed),
        TYPE_AAAA => <[u8; 16]>::try_from(record.rdata)
            .map(|b| Some(IpAddr::from(b)))
            .map_err(malformed),
        _ => Ok(None),
    }
}

/// Reduce a validated upstream reply to what the client asked for: the answer section, or
/// the SOA of a negative answer. The additional section is always dropped, so records
/// the client did not ask for never reach it.
fn build_client_response(
    reply: &[u8],
    client_query: &[u8],
    question_end: usize,
    block_private_ips: bool,
) -> Result<Vec<u8>, ForwardError> {
    let malformed = || ForwardError::Upstream("malformed response".to_string());
    let qtype = u16_at(client_query, question_end - 4).ok_or_else(malformed)?;
    let mut truncated = reply[2] & 0x02 != 0;
    let mut ancount = u16_at(reply, 6).ok_or_else(malformed)?;
    let mut nscount = 0u16;
    let mut end = question_end;

    if truncated {
        ancount = 0;
    }
    for _ in 0..ancount {
        let record = read_record(reply, end).ok_or_else(malformed)?;
        if record.class != CLASS_IN || ![qtype, TYPE_CNAME, TYPE_DNAME].contains(&record.rtype) {
            return Err(ForwardError::Upstream(
                "response contains records that were not requested".to_string(),
            ));
        }
        if let Some(ip) = address_of(&record)? {
            if block_private_ips && is_disallowed_external_ip(ip) {
                return Err(ForwardError::Rebinding(ip));
            }
        }
        end = record.end;
    }
    if ancount == 0 && !truncated && u16_at(reply, 8).is_some_and(|n| n > 0) {
        if let Some(soa) = read_record(reply, end).filter(|r| r.rtype == TYPE_SOA) {
            nscount = 1;
            end = soa.end;
        }
    }

    let edns = client_edns_size(client_query, question_end);
    let opt_len = if edns.is_some() { 11 } else { 0 };
    if end + opt_len > edns.unwrap_or(CLASSIC_UDP_SIZE) {
        truncated = true;
        ancount = 0;
        nscount = 0;
        end = question_end;
    }

    let mut out = Vec::with_capacity(end + opt_len);
    out.extend_from_slice(&client_query[..2]);
    out.push(0x80 | (u8::from(truncated) << 1) | (client_query[2] & 0x01)); // QR=1, TC, RD copied
    out.push(0x80 | (reply[3] & 0x0F)); // RA=1, RCODE
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&nscount.to_be_bytes());
    out.extend_from_slice(&u16::from(edns.is_some()).to_be_bytes());
    // Echo the client's own spelling of the name; some resolvers verify its letter case.
    out.extend_from_slice(&client_query[HEADER_LEN..question_end]);
    out.extend_from_slice(&reply[question_end..end]);
    if edns.is_some() {
        push_opt(&mut out);
    }
    Ok(out)
}

/// Run the reply checks as [`Forwarder::resolve`] does. Used by the fuzz target.
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_reply(client_query: &[u8], question_end: usize, reply: &[u8]) {
    let query = build_upstream_query([reply[0], reply[1]], client_query, question_end);
    if answers_query(reply, &query, question_end) {
        if let Ok(out) = build_client_response(reply, client_query, question_end, true) {
            assert!(out.len() <= usize::from(EDNS_UDP_SIZE));
            assert_eq!(
                out[HEADER_LEN..question_end],
                client_query[HEADER_LEN..question_end]
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::build_dns_query;

    fn record(rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut r = vec![0xC0, 0x0C];
        r.extend_from_slice(&rtype.to_be_bytes());
        r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend_from_slice(rdata);
        r
    }

    fn reply(
        query: &[u8],
        answers: &[Vec<u8>],
        authority: &[Vec<u8>],
        extra: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = answers.len() as u8;
        r[9] = authority.len() as u8;
        r[11] = extra.len() as u8;
        for rec in answers.iter().chain(authority).chain(extra) {
            r.extend_from_slice(rec);
        }
        r
    }

    fn with_edns(mut query: Vec<u8>, size: u16) -> Vec<u8> {
        query[11] = 1;
        query.push(0);
        query.extend_from_slice(&TYPE_OPT.to_be_bytes());
        query.extend_from_slice(&size.to_be_bytes());
        query.extend_from_slice(&[0; 6]);
        query
    }

    #[test]
    fn upstream_query_carries_only_the_normalized_question() {
        let clean = build_dns_query(0x1111, "api.example.com", TYPE_A).unwrap();
        let end = clean.len();
        let expected = build_upstream_query([7, 7], &clean, end);
        assert_eq!(expected.len(), end + 11);

        let mut smuggling = build_dns_query(0x2222, "aPi.ExAmPlE.cOm", TYPE_A).unwrap();
        smuggling[2] |= 0x06; // AA and TC
        smuggling[3] = 0x7F;
        smuggling[9] = 9;
        smuggling.extend_from_slice(b"stolen-secret");
        assert_eq!(build_upstream_query([7, 7], &smuggling, end), expected);
    }

    #[test]
    fn replies_must_match_transaction_and_question() {
        let q = build_dns_query(0x1234, "a.example", TYPE_A).unwrap();
        let end = q.len();
        let good = reply(&q, &[], &[], &[]);
        assert!(answers_query(&good, &q, end));

        let mut wrong_id = good.clone();
        wrong_id[0] ^= 1;
        assert!(!answers_query(&wrong_id, &q, end));
        assert!(!answers_query(&q, &q, end), "QR=0");
        let other = build_dns_query(0x1234, "b.example", TYPE_A).unwrap();
        assert!(!answers_query(&reply(&other, &[], &[], &[]), &q, end));
        assert!(!answers_query(&good[..end - 1], &q, end));
        assert!(!answers_query(&[], &q, end));
    }

    #[test]
    fn response_keeps_answers_and_drops_everything_unrequested() {
        let mut q = build_dns_query(0xABCD, "WwW.example.com", TYPE_A).unwrap();
        let end = q.len();
        q.extend_from_slice(b"junk");
        let upstream_q = build_dns_query(0x0001, "www.example.com", TYPE_A).unwrap();
        let answers = [
            record(TYPE_CNAME, &[0xC0, 0x10]),
            record(TYPE_A, &[93, 184, 216, 34]),
        ];
        let glue = record(TYPE_A, &[10, 0, 0, 1]);
        let r = reply(&upstream_q, &answers, &[record(2, &[0xC0, 0x10])], &[glue]);

        let out = build_client_response(&r, &q, end, true).unwrap();
        assert_eq!(out[..2], [0xAB, 0xCD]);
        assert_eq!(out[4..12], [0, 1, 0, 2, 0, 0, 0, 0]);
        assert_eq!(
            out[HEADER_LEN..end],
            q[HEADER_LEN..end],
            "client letter case"
        );
        assert_eq!(out[end..], answers.concat());

        let txt = reply(&upstream_q, &[record(16, b"\x05hello")], &[], &[]);
        assert!(matches!(
            build_client_response(&txt, &q, end, true),
            Err(ForwardError::Upstream(_))
        ));
    }

    #[test]
    fn negative_answers_keep_the_soa_and_rcode() {
        let q = build_dns_query(1, "missing.example.com", TYPE_A).unwrap();
        let soa = record(TYPE_SOA, &[0; 22]);
        let mut r = reply(&q, &[], std::slice::from_ref(&soa), &[]);
        r[3] |= RCODE_NXDOMAIN;
        let out = build_client_response(&r, &q, q.len(), true).unwrap();
        assert_eq!(out[3] & 0x0F, RCODE_NXDOMAIN);
        assert_eq!(out[6..10], [0, 0, 0, 1]);
        assert_eq!(out[q.len()..], soa);
    }

    #[test]
    fn private_answers_are_refused_only_for_external_names() {
        for (qtype, rdata) in [
            (TYPE_A, vec![127, 0, 0, 1]),
            (TYPE_A, vec![169, 254, 169, 254]),
            (TYPE_A, vec![10, 1, 2, 3]),
            (TYPE_AAAA, Ipv6Addr::LOCALHOST.octets().to_vec()),
            (
                TYPE_AAAA,
                "::ffff:10.0.0.1"
                    .parse::<Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
            ),
        ] {
            let q = build_dns_query(1, "rebind.example", qtype).unwrap();
            let public = if qtype == TYPE_A {
                vec![record(TYPE_A, &[8, 8, 8, 8])]
            } else {
                vec![]
            };
            let r = reply(
                &q,
                &[public, vec![record(qtype, &rdata)]].concat(),
                &[],
                &[],
            );
            assert!(matches!(
                build_client_response(&r, &q, q.len(), true),
                Err(ForwardError::Rebinding(_))
            ));
            assert!(build_client_response(&r, &q, q.len(), false).is_ok());
        }
    }

    #[test]
    fn oversized_answers_are_truncated_to_the_client_limit() {
        let q = build_dns_query(1, "big.example", TYPE_A).unwrap();
        let end = q.len();
        let r = reply(&q, &vec![record(TYPE_A, &[8, 8, 8, 8]); 40], &[], &[]);
        assert!(r.len() > CLASSIC_UDP_SIZE);

        let out = build_client_response(&r, &q, end, true).unwrap();
        assert_eq!(out.len(), end);
        assert_eq!(out[2] & 0x02, 0x02, "TC");
        assert_eq!(out[6..8], [0, 0]);

        let out = build_client_response(&r, &with_edns(q.clone(), 4096), end, true).unwrap();
        assert_eq!(out[2] & 0x02, 0);
        assert_eq!(out[6..12], [0, 40, 0, 0, 0, 1], "answers and OPT");
        assert_eq!(out.len(), r.len() + 11);

        let mut tc = reply(&q, &[], &[], &[]);
        tc[2] |= 0x02;
        let out = build_client_response(&tc, &q, end, true).unwrap();
        assert_eq!(out[2] & 0x02, 0x02);
    }

    #[test]
    fn malformed_replies_never_panic() {
        let q = with_edns(build_dns_query(1, "x.example", TYPE_A).unwrap(), 1232);
        let end = q.len() - 11;
        let r = reply(&q[..end], &[record(TYPE_A, &[8, 8, 8, 8])], &[], &[]);
        for cut in end..r.len() {
            assert!(
                build_client_response(&r[..cut], &q, end, true).is_err(),
                "{cut}"
            );
        }
        for pos in end..r.len() {
            for byte in 0..=255u8 {
                let mut bad = r.clone();
                bad[pos] = byte;
                let _ = build_client_response(&bad, &q, end, true);
            }
        }
        let mut self_pointer = r.clone();
        self_pointer[end + 1] = end as u8;
        assert!(build_client_response(&self_pointer, &q, end, true).is_err());
    }

    #[test]
    fn upstream_addresses_are_validated() {
        assert_eq!(parse_upstream("1.1.1.1").unwrap().port(), 53);
        assert_eq!(parse_upstream("::1").unwrap().port(), 53);
        assert_eq!(parse_upstream("[::1]:5300").unwrap().port(), 5300);
        for bad in [
            "",
            "dns.google",
            "1.1.1.1:0",
            "0.0.0.0:53",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(parse_upstream(bad).is_err(), "{bad}");
        }

        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert!(is_forwarding_loop(
            addr("127.0.0.1:53"),
            addr("127.0.0.1:53")
        ));
        assert!(is_forwarding_loop(addr("0.0.0.0:53"), addr("127.0.0.1:53")));
        assert!(is_forwarding_loop(addr("0.0.0.0:53"), addr("[::1]:53")));
        assert!(!is_forwarding_loop(
            addr("127.0.0.1:5353"),
            addr("127.0.0.1:53")
        ));
        assert!(!is_forwarding_loop(addr("0.0.0.0:53"), addr("1.1.1.1:53")));
    }

    #[test]
    fn forwarding_slots_are_bounded_and_released() {
        let fwd = Arc::new(Forwarder::new("127.0.0.1:53".parse().unwrap()));
        let slots: Vec<_> = (0..MAX_IN_FLIGHT)
            .map(|_| fwd.acquire().expect("slot"))
            .collect();
        assert!(fwd.acquire().is_none());
        drop(slots);
        assert!(fwd.acquire().is_some());
    }

    #[test]
    fn exchange_ignores_spoofed_replies_and_times_out() {
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut fwd = Forwarder::new(upstream.local_addr().unwrap());
        fwd.timeout = Duration::from_millis(300);
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = upstream.recv_from(&mut buf).unwrap();
            let mut q = buf[..n - 11].to_vec();
            q[11] = 0;
            let mut spoof = reply(&q, &[record(TYPE_A, &[6, 6, 6, 6])], &[], &[]);
            spoof[0] ^= 0xFF;
            upstream.send_to(&spoof, peer).unwrap();
            let real = reply(&q, &[record(TYPE_A, &[8, 8, 8, 8])], &[], &[]);
            upstream.send_to(&real, peer).unwrap();
            upstream.recv_from(&mut buf).unwrap(); // Second query is never answered.
            upstream
        });
        let q = build_dns_query(5, "a.example", TYPE_A).unwrap();
        let out = fwd.resolve(&q, q.len(), true).unwrap();
        assert_eq!(out[out.len() - 4..], [8, 8, 8, 8]);

        let started = Instant::now();
        let err = fwd.resolve(&q, q.len(), true).unwrap_err();
        assert_eq!(err, ForwardError::Upstream("timed out".to_string()));
        assert!(started.elapsed() < Duration::from_secs(2));
        server.join().unwrap();
    }
}
