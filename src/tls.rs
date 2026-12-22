//! TLS for connections from the proxy to upstream servers.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{Error, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Instant;

pub(crate) type TlsStream = StreamOwned<ClientConnection, DeadlineSocket>;

/// Build a client configuration that trusts Mozilla's root certificates, plus any in the
/// PEM file `extra_ca_file` when it is not empty.
pub(crate) fn client_config(extra_ca_file: &str) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if !extra_ca_file.is_empty() {
        let fail = |e: String| format!("server.upstream_ca_file {extra_ca_file:?}: {e}");
        let mut added = 0;
        for cert in CertificateDer::pem_file_iter(extra_ca_file).map_err(|e| fail(e.to_string()))? {
            let cert = cert.map_err(|e| fail(e.to_string()))?;
            roots.add(cert).map_err(|e| fail(e.to_string()))?;
            added += 1;
        }
        if added == 0 {
            return Err(fail("contains no certificates".to_string()));
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS setup: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Complete a TLS handshake with `host` over `socket`, verifying its certificate.
pub(crate) fn connect(
    config: &Arc<ClientConfig>,
    host: &str,
    socket: TcpStream,
    deadline: Instant,
) -> Result<TlsStream, String> {
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("{host:?} is not a valid TLS server name"))?;
    let mut connection = ClientConnection::new(Arc::clone(config), name)
        .map_err(|e| format!("TLS setup for {host:?}: {e}"))?;
    let mut socket = DeadlineSocket { socket, deadline };
    while connection.is_handshaking() {
        connection
            .complete_io(&mut socket)
            .map_err(|e| format!("TLS handshake with {host:?} failed: {e}"))?;
    }
    Ok(StreamOwned::new(connection, socket))
}

/// A socket whose every read and write is bounded by one absolute deadline. A single TLS
/// operation can involve many socket operations, so a per-operation timeout would let a
/// slow peer hold the connection open indefinitely.
pub(crate) struct DeadlineSocket {
    socket: TcpStream,
    pub(crate) deadline: Instant,
}

impl DeadlineSocket {
    fn remaining(&self) -> std::io::Result<std::time::Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(ErrorKind::TimedOut, "I/O deadline exceeded"));
        }
        Ok(remaining)
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buf)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.socket.flush()
    }
}
