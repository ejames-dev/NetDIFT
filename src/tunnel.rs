//! Building blocks for `CONNECT` tunnels: reading the server name a client asks for in its
//! TLS ClientHello, and relaying bytes while a policy check keeps passing.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

/// Largest ClientHello accepted, including record headers. Real ones are under 4 KiB.
pub(crate) const MAX_CLIENT_HELLO_BYTES: usize = 32 * 1024;
const MAX_TLS_RECORD_BYTES: usize = 1 << 14;
const RELAY_BUFFER_BYTES: usize = 16 * 1024;

const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const EXT_ENCRYPTED_SERVER_NAME: u16 = 0xffce;

/// Fatal `access_denied` alert, so a refused client reports why instead of a bare hangup.
pub(crate) const TLS_ALERT_ACCESS_DENIED: [u8; 7] = [21, 3, 3, 0, 2, 2, 49];

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ClientHello {
    pub(crate) server_name: Option<String>,
    /// Whether an Encrypted Client Hello is present. It may hold a different server name, or
    /// random filler that browsers send on purpose; the two cannot be told apart.
    pub(crate) encrypted: bool,
}

/// Parse the ClientHello at the start of `data`. Returns `Ok(None)` when more bytes are
/// needed. Anything ambiguous is an error, because a server that read it differently could
/// be asked for a host NetDIFT did not approve.
pub(crate) fn parse_client_hello(data: &[u8]) -> Result<Option<ClientHello>, String> {
    let mut handshake = Vec::new();
    let mut rest = data;
    loop {
        match rest {
            [] => return Ok(None),
            [kind, ..] if *kind != RECORD_HANDSHAKE => {
                return Err("the client did not start a TLS handshake".to_string());
            }
            [_, major, ..] if *major != 3 => {
                return Err("unsupported TLS record version".to_string());
            }
            _ => {}
        }
        if rest.len() < 5 {
            return Ok(None);
        }
        let len = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        if len == 0 || len > MAX_TLS_RECORD_BYTES {
            return Err("invalid TLS record length".to_string());
        }
        let available = rest.len().min(5 + len);
        handshake.extend_from_slice(&rest[5..available]);

        if let Some(&kind) = handshake.first() {
            if kind != HANDSHAKE_CLIENT_HELLO {
                return Err("the first TLS message is not a ClientHello".to_string());
            }
        }
        if let [_, a, b, c, body @ ..] = handshake.as_slice() {
            let expected = u32::from_be_bytes([0, *a, *b, *c]) as usize;
            if expected > MAX_CLIENT_HELLO_BYTES {
                return Err("TLS ClientHello is too large".to_string());
            }
            if body.len() > expected {
                return Err("unexpected data after the TLS ClientHello".to_string());
            }
            if available == 5 + len && body.len() == expected {
                return parse_client_hello_body(body)
                    .ok_or_else(|| "malformed TLS ClientHello".to_string())?
                    .map(Some);
            }
        }
        if available < 5 + len {
            return Ok(None);
        }
        rest = &rest[available..];
    }
}

/// Outer `None` means malformed; the inner error explains a well-formed but refused hello.
fn parse_client_hello_body(body: &[u8]) -> Option<Result<ClientHello, String>> {
    let mut r = Reader(body);
    r.take(2 + 32)?;
    r.vec8()?;
    r.vec16()?;
    r.vec8()?;
    let mut server_name = None;
    let mut encrypted = false;
    if !r.0.is_empty() {
        let mut extensions = Reader(r.vec16()?);
        while !extensions.0.is_empty() {
            let kind = extensions.u16()?;
            let content = extensions.vec16()?;
            match kind {
                EXT_SERVER_NAME => {
                    let mut content = Reader(content);
                    let mut names = Reader(content.vec16()?);
                    let name_type = names.take(1)?[0];
                    let name = names.vec16()?;
                    if server_name.is_some()
                        || name_type != 0
                        || name.is_empty()
                        || !name.is_ascii()
                        || !names.0.is_empty()
                        || !content.0.is_empty()
                    {
                        return None;
                    }
                    server_name = Some(String::from_utf8_lossy(name).into_owned());
                }
                EXT_ENCRYPTED_CLIENT_HELLO if encrypted => return None,
                EXT_ENCRYPTED_CLIENT_HELLO => encrypted = true,
                EXT_ENCRYPTED_SERVER_NAME => {
                    return Some(Err(
                        "the client uses encrypted SNI, which hides the real server name"
                            .to_string(),
                    ));
                }
                _ => {}
            }
        }
    }
    r.0.is_empty().then_some(Ok(ClientHello {
        server_name,
        encrypted,
    }))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.take(1)?[0];
        self.take(usize::from(n))
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

/// Check that a ClientHello asks for `host`, the name policy approved. Many sites share one
/// CDN address, so without this a tunnel to an approved host could reach another site.
pub(crate) fn check_server_name(hello: &ClientHello, host: &str) -> Result<(), String> {
    match (&hello.server_name, host.parse::<IpAddr>().is_ok()) {
        (None, true) if hello.encrypted => {
            Err("the TLS handshake hides the server name and shows no other".to_string())
        }
        (None, true) => Ok(()),
        (Some(name), false) if name.eq_ignore_ascii_case(host) => Ok(()),
        (Some(name), _) => Err(format!("the TLS handshake asks for {name:?} instead")),
        (None, false) => Err("the TLS handshake does not name a server".to_string()),
    }
}

pub(crate) struct Relayed<E> {
    pub(crate) sent: u64,
    pub(crate) received: u64,
    /// The error from the policy check that ended the tunnel, if one did.
    pub(crate) refused: Option<E>,
}

/// Relay bytes both ways, starting with `initial` from the client, until both sides close,
/// nothing moves for `idle`, or `permit` fails. `permit` runs after each read and before the
/// data is passed on, so no bytes read after a session becomes tainted can leave.
pub(crate) fn relay<E: Send>(
    client: &TcpStream,
    upstream: &TcpStream,
    initial: &[u8],
    idle: Duration,
    permit: impl Fn() -> Result<(), E> + Sync,
) -> Relayed<E> {
    let shared = Shared {
        client,
        upstream,
        idle,
        permit,
        last_activity: Mutex::new(Instant::now()),
        refused: Mutex::new(None),
    };
    for socket in [client, upstream] {
        let _ = socket.set_nodelay(true);
        let _ = socket.set_write_timeout(Some(idle));
    }
    let (sent, received) = (AtomicU64::new(0), AtomicU64::new(0));
    thread::scope(|scope| {
        scope.spawn(|| shared.pump(upstream, client, &[], &received));
        shared.pump(client, upstream, initial, &sent);
    });
    Relayed {
        sent: sent.into_inner(),
        received: received.into_inner(),
        refused: shared.refused.into_inner().expect("relay lock poisoned"),
    }
}

struct Shared<'a, E, F> {
    client: &'a TcpStream,
    upstream: &'a TcpStream,
    idle: Duration,
    permit: F,
    last_activity: Mutex<Instant>,
    refused: Mutex<Option<E>>,
}

impl<E, F: Fn() -> Result<(), E>> Shared<'_, E, F> {
    fn pump(&self, from: &TcpStream, to: &TcpStream, initial: &[u8], count: &AtomicU64) {
        if self.copy(from, to, initial, count).is_none() {
            // Also wakes the other direction if it is blocked in a read or write.
            let _ = self.client.shutdown(Shutdown::Both);
            let _ = self.upstream.shutdown(Shutdown::Both);
        }
    }

    /// Returns `Some` when `from` closed cleanly and `None` when the tunnel must end.
    fn copy(
        &self,
        mut from: &TcpStream,
        to: &TcpStream,
        initial: &[u8],
        count: &AtomicU64,
    ) -> Option<()> {
        if !initial.is_empty() {
            self.forward(to, initial, count)?;
        }
        let mut buf = vec![0u8; RELAY_BUFFER_BYTES];
        loop {
            let quiet = self
                .last_activity
                .lock()
                .expect("relay lock poisoned")
                .elapsed();
            let remaining = self.idle.checked_sub(quiet).filter(|d| !d.is_zero())?;
            from.set_read_timeout(Some(remaining)).ok()?;
            match from.read(&mut buf) {
                Ok(0) => {
                    let _ = to.shutdown(Shutdown::Write);
                    return Some(());
                }
                Ok(n) => self.forward(to, &buf[..n], count)?,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                    ) => {}
                Err(_) => return None,
            }
        }
    }

    fn forward(&self, mut to: &TcpStream, data: &[u8], count: &AtomicU64) -> Option<()> {
        if let Err(e) = (self.permit)() {
            self.refused
                .lock()
                .expect("relay lock poisoned")
                .get_or_insert(e);
            return None;
        }
        to.write_all(data).ok()?;
        count.fetch_add(data.len() as u64, Ordering::Relaxed);
        *self.last_activity.lock().expect("relay lock poisoned") = Instant::now();
        Some(())
    }
}

/// Entry point for the `client_hello` fuzz target. Not a stable API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_client_hello(data: &[u8]) {
    let whole = parse_client_hello(data);
    // A decision must not change as more bytes arrive, or the check could be bypassed by
    // splitting the handshake across packets.
    let half = parse_client_hello(&data[..data.len() / 2]);
    if !matches!(half, Ok(None)) {
        assert_eq!(half, whole);
    }
    if let Ok(Some(hello)) = whole {
        let _ = check_server_name(&hello, "example.com");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    /// A ClientHello from a real TLS client.
    pub(crate) fn real_client_hello(host: &str) -> Vec<u8> {
        let config = crate::tls::client_config("").unwrap();
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::clone(&config), name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    /// A ClientHello for `host` that also carries an Encrypted Client Hello, as browsers send.
    pub(crate) fn browser_client_hello(host: &str) -> Vec<u8> {
        hello_with(&[(0, &sni(host.as_bytes())), (0xfe0d, &[0; 200])])
    }

    fn hello_with(extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let vec16 = |b: &[u8]| [&(b.len() as u16).to_be_bytes()[..], b].concat();
        let mut ext = Vec::new();
        for (kind, content) in extensions {
            ext.extend(kind.to_be_bytes());
            ext.extend(vec16(content));
        }
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend(vec16(&ext));
        let mut handshake = vec![1, 0];
        handshake.extend(vec16(&body));
        records(&handshake, usize::MAX)
    }

    fn records(handshake: &[u8], size: usize) -> Vec<u8> {
        handshake
            .chunks(size.min(handshake.len()))
            .flat_map(|c| [&[22, 3, 1][..], &(c.len() as u16).to_be_bytes(), c].concat())
            .collect()
    }

    fn sni(name: &[u8]) -> Vec<u8> {
        let mut entry = vec![0];
        entry.extend((name.len() as u16).to_be_bytes());
        entry.extend(name);
        [&(entry.len() as u16).to_be_bytes()[..], &entry].concat()
    }

    #[test]
    fn reads_the_server_name_however_the_hello_is_split() {
        let whole = real_client_hello("api.example.com");
        let expected = Ok(Some(ClientHello {
            server_name: Some("api.example.com".to_string()),
            encrypted: false,
        }));
        assert_eq!(parse_client_hello(&whole), expected);
        for cut in 0..whole.len() {
            assert_eq!(parse_client_hello(&whole[..cut]), Ok(None), "cut at {cut}");
        }
        for size in [1, 3, 100] {
            assert_eq!(parse_client_hello(&records(&whole[5..], size)), expected);
        }
        assert_eq!(
            parse_client_hello(&real_client_hello("192.0.2.1"))
                .unwrap()
                .unwrap()
                .server_name,
            None
        );
    }

    #[test]
    fn refuses_ambiguous_hidden_or_non_tls_starts() {
        let good = sni(b"a.example");
        assert!(parse_client_hello(&hello_with(&[(0, &good)]))
            .unwrap()
            .is_some());

        let two_names = [&[0, 24][..], &good[2..], &good[2..]].concat();
        for (case, bytes) in [
            ("duplicate", hello_with(&[(0, &good), (0, &good)])),
            ("two names", hello_with(&[(0, &two_names)])),
            ("empty name", hello_with(&[(0, &sni(b""))])),
            ("non-ascii", hello_with(&[(0, &sni(b"\xff"))])),
            (
                "duplicate ech",
                hello_with(&[(0, &good), (0xfe0d, &[1]), (0xfe0d, &[1])]),
            ),
            ("esni", hello_with(&[(0, &good), (0xffce, &[1])])),
            ("http", b"GET / HTTP/1.1\r\n".to_vec()),
            ("ssh", b"S".to_vec()),
            ("alert", vec![21, 3, 3, 0, 2, 2, 49]),
            ("empty record", vec![22, 3, 1, 0, 0]),
            ("huge record", vec![22, 3, 1, 0xff, 0xff]),
            ("huge hello", vec![22, 3, 1, 0, 4, 1, 0xff, 0, 0]),
            ("server hello", vec![22, 3, 1, 0, 4, 2]),
        ] {
            assert!(parse_client_hello(&bytes).is_err(), "{case}");
        }

        let mut trailing = hello_with(&[(0, &good)]);
        trailing.push(0);
        let len = (trailing.len() - 5) as u16;
        trailing[3..5].copy_from_slice(&len.to_be_bytes());
        assert!(parse_client_hello(&trailing).is_err());
    }

    #[test]
    fn reports_encrypted_client_hello_and_the_visible_name() {
        let hello = parse_client_hello(&browser_client_hello("a.example"))
            .unwrap()
            .unwrap();
        assert!(hello.encrypted);
        assert_eq!(hello.server_name.as_deref(), Some("a.example"));
    }

    #[test]
    fn server_name_must_match_the_approved_host() {
        let named = |n: &str| ClientHello {
            server_name: Some(n.to_string()),
            encrypted: false,
        };
        let unnamed = ClientHello {
            server_name: None,
            encrypted: false,
        };
        assert!(check_server_name(&named("API.example.com"), "api.example.com").is_ok());
        assert!(check_server_name(&unnamed, "192.0.2.1").is_ok());
        assert!(check_server_name(&unnamed, "2001:db8::1").is_ok());
        let hidden = ClientHello {
            server_name: None,
            encrypted: true,
        };
        assert!(check_server_name(&hidden, "192.0.2.1").is_err());
        assert!(check_server_name(&named("evil.example"), "api.example.com").is_err());
        assert!(check_server_name(&named("evil.example"), "192.0.2.1").is_err());
        assert!(check_server_name(&unnamed, "api.example.com").is_err());
    }
}
