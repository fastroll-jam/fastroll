use crate::{
    certs::{cert::load_mock_certs_and_key, dangerous_verifier::SkipServerVerification},
    error::NetworkError,
};
use fr_crypto::types::Ed25519PubKey;
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    TransportConfig,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::{
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::Arc,
    time::Duration,
};

pub const JAM_QUIC_ALPN: &[u8] = b"jamnp-s/0/03c6255f";

#[derive(Debug, Clone)]
pub struct QuicEndpoint {
    inner: quinn::Endpoint,
}

impl QuicEndpoint {
    pub fn new(listen_addr: SocketAddrV6) -> Result<Self, NetworkError> {
        // Using dangerous certs
        let (certs, key) = load_mock_certs_and_key();
        Ok(Self {
            inner: Self::configure_endpoint(listen_addr, certs, key)?,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, NetworkError> {
        self.inner
            .local_addr()
            .map_err(|_| NetworkError::InvalidLocalAddr)
    }

    pub async fn accept(&self) -> Option<quinn::Incoming> {
        self.inner.accept().await
    }

    pub async fn connect(
        &self,
        peer_socket_addr: SocketAddrV6,
        peer_ed25519_key: &Ed25519PubKey,
    ) -> Result<quinn::Connection, NetworkError> {
        Ok(self
            .inner
            .connect(
                SocketAddr::V6(peer_socket_addr),
                &peer_ed25519_key.as_dns_name(),
            )?
            .await?)
    }

    /// Configures a QUIC endpoint as a server, which can both initiate and accept connections.
    fn configure_endpoint(
        listen_addr: SocketAddrV6,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<quinn::Endpoint, NetworkError> {
        let listen_addr = SocketAddr::new(IpAddr::V6(*listen_addr.ip()), listen_addr.port());
        let mut endpoint = quinn::Endpoint::server(Self::server_config(certs, key), listen_addr)?;
        endpoint.set_default_client_config(Self::client_config());
        Ok(endpoint)
    }

    fn server_config(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> quinn::ServerConfig {
        // Crypto Config
        let mut server_crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs.clone(), key)
            .unwrap();
        server_crypto.alpn_protocols = vec![JAM_QUIC_ALPN.to_vec()];
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_crypto).unwrap(),
        ));

        // Transport Config
        let mut transport_config = TransportConfig::default();
        transport_config
            .keep_alive_interval(Some(Duration::from_secs(5)))
            .max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
        server_config.transport = Arc::new(transport_config);

        server_config
    }

    fn client_config() -> quinn::ClientConfig {
        // Insecure connection
        let mut client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(SkipServerVerification::new())
            .with_no_client_auth();
        client_crypto.alpn_protocols = vec![JAM_QUIC_ALPN.to_vec()];
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto).unwrap()))
    }
}
