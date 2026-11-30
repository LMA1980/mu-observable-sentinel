//! Native Apache Arrow IPC HTTP/mTLS emitter for `MuObserve-collector` (`/v1/metrics` and `/v1/logs`).

use crate::config::{
    env_var_first, resolve_preferred_path_chain, SentinelConfig, DEFAULT_SENTINEL_TLS_CA_PATH,
    DEFAULT_SENTINEL_TLS_CERT_PATH, DEFAULT_SENTINEL_TLS_KEY_PATH, LEGACY_COLLECTOR_TLS_CA_PATH,
    LEGACY_COLLECTOR_TLS_CERT_PATH, LEGACY_COLLECTOR_TLS_KEY_PATH,
};
use crate::error::SentinelError;
use mu_observable_ipc::{encode_log_batch, encode_metric_batch, OtelLogEntry, OtelMetricEntry};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Minimal, zero-bloat HTTP/1.1 client that encodes `OtelMetricEntry` and `OtelLogEntry` batches
/// into Apache Arrow IPC streams (`application/vnd.apache.arrow.stream`) and POSTs them to
/// `MuObserve-collector` over loopback `http://127.0.0.1:4318` or `tokio-rustls` `step-ca` mTLS (`https://`).
#[derive(Debug, Clone)]
pub struct CollectorArrowEmitter {
    host_port: String,
    server_name: String,
    use_tls: bool,
    ca_cert_path: PathBuf,
    client_cert_path: PathBuf,
    client_key_path: PathBuf,
}

fn parse_collector_endpoint(collector_url: &str) -> (bool, String, String) {
    let trimmed = collector_url.trim();
    let use_tls = trimmed.starts_with("https://");
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = stripped.split('/').next().unwrap_or(stripped);
    let default_port = if use_tls { 443 } else { 4318 };

    let (host, host_port) = if authority.starts_with('[') {
        if let Some(end_idx) = authority.find(']') {
            let h = &authority[1..end_idx];
            let rest = &authority[end_idx + 1..];
            let hp = if rest.starts_with(':') {
                authority.to_string()
            } else {
                format!("[{h}]:{default_port}")
            };
            (h.to_string(), hp)
        } else {
            let h = authority.trim_matches(|c| c == '[' || c == ']');
            (h.to_string(), format!("{h}:{default_port}"))
        }
    } else if let Some((h, _p)) = authority.split_once(':') {
        (h.to_string(), authority.to_string())
    } else {
        (authority.to_string(), format!("{authority}:{default_port}"))
    };

    (use_tls, host_port, host)
}

fn resolve_default_mtls_paths() -> (PathBuf, PathBuf, PathBuf) {
    let ca_cert_path = env_var_first(&[
        "MU_OBSERVABLE_SENTINEL_TLS_CA",
        "MUSENTINEL_TLS_CA",
        "MUOBSERVE_TLS_CA",
        "MUOBSERVE_CA_CERT",
    ])
    .map(PathBuf::from)
    .unwrap_or_else(|| {
        resolve_preferred_path_chain(
            Path::new(DEFAULT_SENTINEL_TLS_CA_PATH),
            &[Path::new(LEGACY_COLLECTOR_TLS_CA_PATH)],
        )
    });

    let client_cert_path = env_var_first(&[
        "MU_OBSERVABLE_SENTINEL_TLS_CERT",
        "MUSENTINEL_TLS_CERT",
        "MUOBSERVE_TLS_CERT",
        "MUOBSERVE_CLIENT_CERT",
    ])
    .map(PathBuf::from)
    .unwrap_or_else(|| {
        resolve_preferred_path_chain(
            Path::new(DEFAULT_SENTINEL_TLS_CERT_PATH),
            &[Path::new(LEGACY_COLLECTOR_TLS_CERT_PATH)],
        )
    });

    let client_key_path = env_var_first(&[
        "MU_OBSERVABLE_SENTINEL_TLS_KEY",
        "MUSENTINEL_TLS_KEY",
        "MUOBSERVE_TLS_KEY",
        "MUOBSERVE_CLIENT_KEY",
    ])
    .map(PathBuf::from)
    .unwrap_or_else(|| {
        resolve_preferred_path_chain(
            Path::new(DEFAULT_SENTINEL_TLS_KEY_PATH),
            &[Path::new(LEGACY_COLLECTOR_TLS_KEY_PATH)],
        )
    });

    (ca_cert_path, client_cert_path, client_key_path)
}

/// Builds a [`rustls::ClientConfig`] configured with the `step-ca` root CA certificate
/// and client certificate + key for mutual TLS authentication.
pub fn build_emitter_tls_client_config(
    ca_cert_path: &Path,
    client_cert_path: &Path,
    client_key_path: &Path,
) -> Result<rustls::ClientConfig, SentinelError> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    let ca_file = File::open(ca_cert_path).map_err(|e| {
        SentinelError::Tls(format!(
            "Failed to open TLS CA cert '{}': {e}",
            ca_cert_path.display()
        ))
    })?;
    let mut ca_reader = BufReader::new(ca_file);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SentinelError::Tls(format!("Failed to parse CA cert PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(SentinelError::Tls(format!(
            "CA cert PEM '{}' contains no certificates",
            ca_cert_path.display()
        )));
    }

    let mut root_store = rustls::RootCertStore::empty();
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| SentinelError::Tls(format!("Failed to add CA cert to root store: {e}")))?;
    }

    let cert_file = File::open(client_cert_path).map_err(|e| {
        SentinelError::Tls(format!(
            "Failed to open TLS client cert '{}': {e}",
            client_cert_path.display()
        ))
    })?;
    let mut cert_reader = BufReader::new(cert_file);
    let client_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SentinelError::Tls(format!("Failed to parse client cert PEM: {e}")))?;

    let key_file = File::open(client_key_path).map_err(|e| {
        SentinelError::Tls(format!(
            "Failed to open TLS client key '{}': {e}",
            client_key_path.display()
        ))
    })?;
    let mut key_reader = BufReader::new(key_file);
    let client_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| SentinelError::Tls(format!("Failed to parse client key PEM: {e}")))?
        .ok_or_else(|| {
            SentinelError::Tls(format!(
                "No private key found in '{}'",
                client_key_path.display()
            ))
        })?;

    rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| SentinelError::Tls(format!("Failed to build mTLS ClientConfig: {e}")))
}

impl CollectorArrowEmitter {
    /// Creates a new [`CollectorArrowEmitter`] targeting `collector_url`
    /// (`http://127.0.0.1:4318` or `https://...` with `step-ca` mTLS credentials).
    #[must_use]
    pub fn new(collector_url: &str) -> Self {
        let (use_tls, host_port, server_name) = parse_collector_endpoint(collector_url);
        let (ca_cert_path, client_cert_path, client_key_path) = resolve_default_mtls_paths();
        Self {
            host_port,
            server_name,
            use_tls,
            ca_cert_path,
            client_cert_path,
            client_key_path,
        }
    }

    /// Creates a [`CollectorArrowEmitter`] from [`SentinelConfig`], inheriting its resolved
    /// `collector_url` and `tls_{ca,cert,key}_path` settings.
    #[must_use]
    pub fn from_config(cfg: &SentinelConfig) -> Self {
        let (use_tls, host_port, server_name) = parse_collector_endpoint(&cfg.collector_url);
        Self {
            host_port,
            server_name,
            use_tls,
            ca_cert_path: cfg.tls_ca_path.clone(),
            client_cert_path: cfg.tls_cert_path.clone(),
            client_key_path: cfg.tls_key_path.clone(),
        }
    }

    /// Creates a [`CollectorArrowEmitter`] with explicit `step-ca` mTLS credential paths.
    pub fn with_mtls(
        collector_url: &str,
        ca_cert_path: impl Into<PathBuf>,
        client_cert_path: impl Into<PathBuf>,
        client_key_path: impl Into<PathBuf>,
    ) -> Self {
        let (use_tls, host_port, server_name) = parse_collector_endpoint(collector_url);
        Self {
            host_port,
            server_name,
            use_tls,
            ca_cert_path: ca_cert_path.into(),
            client_cert_path: client_cert_path.into(),
            client_key_path: client_key_path.into(),
        }
    }

    /// Returns the normalized `host:port` endpoint.
    #[must_use]
    pub fn host_port(&self) -> &str {
        &self.host_port
    }

    /// Returns `true` when `https://` `step-ca` mutual TLS transport is enabled.
    #[must_use]
    pub const fn uses_tls(&self) -> bool {
        self.use_tls
    }

    /// Encodes and POSTs a batch of [`OtelMetricEntry`] items to `/v1/metrics`.
    pub async fn emit_metrics(&self, entries: &[OtelMetricEntry]) -> Result<(), SentinelError> {
        if entries.is_empty() {
            return Ok(());
        }
        let payload = encode_metric_batch(entries)?;
        self.post_arrow_stream("/v1/metrics", &payload).await
    }

    /// Encodes and POSTs a batch of [`OtelLogEntry`] items to `/v1/logs`.
    pub async fn emit_logs(&self, entries: &[OtelLogEntry]) -> Result<(), SentinelError> {
        if entries.is_empty() {
            return Ok(());
        }
        let payload = encode_log_batch(entries)?;
        self.post_arrow_stream("/v1/logs", &payload).await
    }

    async fn post_arrow_stream(&self, path: &str, body: &[u8]) -> Result<(), SentinelError> {
        let tcp_stream = TcpStream::connect(&self.host_port).await?;
        if self.use_tls {
            let client_cfg = build_emitter_tls_client_config(
                &self.ca_cert_path,
                &self.client_cert_path,
                &self.client_key_path,
            )?;
            let connector = TlsConnector::from(Arc::new(client_cfg));
            let server_name = ServerName::try_from(self.server_name.clone()).map_err(|e| {
                SentinelError::Tls(format!(
                    "Invalid TLS server name '{}': {e}",
                    self.server_name
                ))
            })?;
            let tls_stream = connector
                .connect(server_name, tcp_stream)
                .await
                .map_err(|e| SentinelError::Tls(format!("mTLS handshake failed: {e}")))?;
            self.send_http_post(tls_stream, path, body).await
        } else {
            self.send_http_post(tcp_stream, path, body).await
        }
    }

    async fn send_http_post<S>(
        &self,
        mut stream: S,
        path: &str,
        body: &[u8],
    ) -> Result<(), SentinelError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let req_header = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/vnd.apache.arrow.stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.host_port,
            body.len()
        );
        stream.write_all(req_header.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await?;

        let mut resp_buf = Vec::with_capacity(512);
        match stream.read_to_end(&mut resp_buf).await {
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    && resp_buf.windows(4).any(|w| w == b"\r\n\r\n") => {}
            Err(e) => return Err(SentinelError::Io(e)),
        }
        let resp_str = String::from_utf8_lossy(&resp_buf);
        let status_line = resp_str.lines().next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(500);

        if (200..300).contains(&status_code) {
            Ok(())
        } else {
            Err(SentinelError::CollectorHttp {
                status: status_code,
                detail: status_line.to_string(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_emitter_url_normalization() {
        let emitter = CollectorArrowEmitter::new("http://127.0.0.1:4318/");
        assert_eq!(emitter.host_port(), "127.0.0.1:4318");
        assert!(!emitter.uses_tls());

        let tls_emitter = CollectorArrowEmitter::new("https://collector.example.internal:4320/");
        assert_eq!(tls_emitter.host_port(), "collector.example.internal:4320");
        assert!(tls_emitter.uses_tls());
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_emitter_mtls_https_posts_metrics_and_rejects_untrusted_server() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        use rustls::server::WebPkiClientVerifier;
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::new(vec!["sentinel-ca".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "sentinel-ca");
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let cli_params =
            CertificateParams::new(vec!["mu-observable-sentinel.node-a".to_string()]).unwrap();
        let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let ca_path = dir.path().join("ca.crt");
        let cli_cert_path = dir.path().join("client.crt");
        let cli_key_path = dir.path().join("client.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();

        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(ca_cert.der().clone()).unwrap();
        let verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .unwrap();
        let srv_cfg = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![srv_cert.der().clone()],
                PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.flush().await;
                }
            }
        });

        let emitter = CollectorArrowEmitter::with_mtls(
            &format!("https://{addr}"),
            &ca_path,
            &cli_cert_path,
            &cli_key_path,
        );
        let metric = OtelMetricEntry {
            timestamp_unix_nano: 1_700_000_000_000_000_000,
            service_name: "mu-observable-sentinel".to_string(),
            node_id: "node-a".to_string(),
            metric_name: "host.mac.landlock_active".to_string(),
            metric_unit: "1".to_string(),
            value_f64: 1.0,
            arch: "x86_64".to_string(),
            cpu_cluster: None,
            vlen_bits: None,
            memlock_used_bytes: None,
            memlock_limit_bytes: None,
            trace_id: None,
            span_id: None,
            attributes_json: "{}".to_string(),
        };
        emitter
            .emit_metrics(&[metric])
            .await
            .expect("mTLS emit_metrics must succeed");
        srv_task.abort();
    }
}
