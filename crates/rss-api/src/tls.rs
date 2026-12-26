//! Optional TLS listener support for the API and MCP HTTP servers.
//!
//! Certificates and private keys are loaded from PEM files. Private keys must
//! not be accessible by group or others on Unix (`chmod 600` recommended).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::serve::Listener;
use axum::Router;
use rss_core::error::{Result, RssError};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

/// Build a rustls acceptor from PEM certificate-chain and private-key files.
#[allow(deprecated)]
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(key_path) {
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(RssError::Config(
                    "TLS private key file must not be accessible by group or others (chmod 600)"
                        .into(),
                ));
            }
        }
    }
    let cert_bytes = std::fs::read(cert_path).map_err(|error| {
        RssError::Config(format!(
            "could not read TLS certificate file: {}",
            error.kind()
        ))
    })?;
    let key_bytes = std::fs::read(key_path).map_err(|error| {
        RssError::Config(format!(
            "could not read TLS private key file: {}",
            error.kind()
        ))
    })?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| RssError::Config("TLS certificate PEM is invalid".into()))?;
    if certs.is_empty() {
        return Err(RssError::Config(
            "TLS certificate file contains no certificates".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|_| RssError::Config("TLS private key PEM is invalid".into()))?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| RssError::Config("TLS certificate and private key do not match".into()))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// An axum [`Listener`] that performs TLS handshakes for accepted TCP streams.
pub struct TlsListener {
    inner: TcpListener,
    acceptor: TlsAcceptor,
}

impl TlsListener {
    /// Wrap a bound TCP listener with a TLS acceptor.
    pub fn new(inner: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self { inner, acceptor }
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    let _ = stream.set_nodelay(true);
                    match self.acceptor.accept(stream).await {
                        Ok(tls) => return (tls, addr),
                        Err(_) => continue,
                    }
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Serve an axum router over TLS on an already-bound TCP listener.
pub async fn serve_router_tls(
    listener: TcpListener,
    router: Router,
    cert_path: &Path,
    key_path: &Path,
) -> Result<()> {
    let acceptor = load_tls_acceptor(cert_path, key_path)?;
    axum::serve(TlsListener::new(listener, acceptor), router)
        .await
        .map_err(|error| RssError::Io(std::io::Error::other(error.to_string())))
}

/// Serve the RSS API state over TLS on an already-bound TCP listener.
pub async fn serve_tls(
    listener: TcpListener,
    state: crate::server::AppState,
    cert_path: &Path,
    key_path: &Path,
) -> Result<()> {
    serve_router_tls(listener, crate::server::router(state), cert_path, key_path).await
}
