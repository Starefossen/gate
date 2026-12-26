//! Dead-man heartbeat: a POST every minute while the allowlist is fresh, so
//! that silence raises the alarm whether gate, its watches or its network fail.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Empty;
use hyper::header::{AUTHORIZATION, HeaderValue};
use hyper::{Method, Request, Uri};
use tracing::warn;

use crate::controller::SyncStatus;
use crate::upstream::{self, ClientType};

const INTERVAL: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Heartbeat {
    client: ClientType<Empty<Bytes>>,
    url: Uri,
    authorization: HeaderValue,
}

impl Heartbeat {
    /// `Ok(None)` when no URL is configured. Errors never contain the values.
    pub fn new(
        url: &str,
        token: &str,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<Option<Self>, &'static str> {
        if url.is_empty() {
            return Ok(None);
        }
        let url: Uri = url.parse().map_err(|_| "HEARTBEAT_URL is not a URL")?;
        let host = match (url.scheme_str(), url.host()) {
            (Some("https"), Some(host)) => host,
            _ => return Err("HEARTBEAT_URL must start with https://"),
        };
        if token.is_empty() {
            return Err("HEARTBEAT_TOKEN is not set");
        }
        let mut authorization = HeaderValue::try_from(format!("Bearer {token}"))
            .map_err(|_| "HEARTBEAT_TOKEN is not a valid header value")?;
        authorization.set_sensitive(true);
        let target = format!("{host}:{}", url.port_u16().unwrap_or(443));
        Ok(Some(Self {
            client: upstream::create_upstream_client(target, tls),
            url,
            authorization,
        }))
    }

    pub async fn run(self, sync: Arc<SyncStatus>) {
        let mut ticks = tokio::time::interval(INTERVAL);
        loop {
            ticks.tick().await;
            if let Err(e) = self.beat(&sync).await {
                warn!(error = %e, "no heartbeat sent");
            }
        }
    }

    async fn beat(&self, sync: &SyncStatus) -> Result<(), Box<dyn std::error::Error>> {
        if !sync.is_fresh() {
            return Err("allowlist is not confirmed by the Kubernetes API".into());
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.url.clone())
            .header(AUTHORIZATION, self.authorization.clone())
            .body(Empty::new())?;
        let response = tokio::time::timeout(TIMEOUT, self.client.request(request)).await??;
        if !response.status().is_success() {
            return Err(format!("endpoint answered {}", response.status()).into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::controller::tests::confirm_all;

    const TOKEN: &str = "s3cret";

    fn new(url: &str, token: &str) -> Result<Option<Heartbeat>, &'static str> {
        Heartbeat::new(url, token, crate::proxy::default_upstream_tls_config())
    }

    #[tokio::test]
    async fn off_when_unset_and_rejects_unsafe_config() {
        assert!(matches!(new("", ""), Ok(None)));
        assert!(matches!(new("", TOKEN), Ok(None)));
        assert!(matches!(
            new("https://example.org/beat", TOKEN),
            Ok(Some(_))
        ));
        assert!(new("http://example.org/beat", TOKEN).is_err());
        assert!(new("example.org", TOKEN).is_err());
        assert!(new("https://example.org/beat", "").is_err());
        assert!(new("https://example.org/beat", "a\nb").is_err());
    }

    #[tokio::test]
    async fn posts_only_while_fresh() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = Arc::new(crate::proxy::crypto_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = tokio::net::TcpListener::bind("localhost:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sent, mut requests) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            for status in ["200 OK", "401 Unauthorized"] {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                sent.send(String::from_utf8_lossy(&buf[..n]).to_lowercase())
                    .unwrap();
                let response =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        let url = format!("https://localhost:{port}/beat?success=true");
        let heartbeat = Heartbeat::new(&url, TOKEN, Arc::new(tls)).unwrap().unwrap();
        let sync = SyncStatus::default();

        assert!(heartbeat.beat(&sync).await.is_err());
        assert!(requests.try_recv().is_err(), "nothing sent before the sync");

        confirm_all(&sync);
        heartbeat.beat(&sync).await.unwrap();
        let request = requests.try_recv().unwrap();
        assert!(request.starts_with("post /beat?success=true http/1.1\r\n"));
        assert!(request.contains(&format!("authorization: bearer {TOKEN}\r\n")));

        let rejected = heartbeat.beat(&sync).await.unwrap_err().to_string();
        assert!(rejected.contains("401"));
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_on_an_endpoint_that_never_answers() {
        let listener = tokio::net::TcpListener::bind("localhost:0").await.unwrap();
        let url = format!(
            "https://localhost:{}/",
            listener.local_addr().unwrap().port()
        );
        let heartbeat = new(&url, TOKEN).unwrap().unwrap();
        let sync = SyncStatus::default();
        confirm_all(&sync);
        let beat = tokio::time::timeout(TIMEOUT * 2, heartbeat.beat(&sync)).await;
        assert!(beat.expect("must not outlive its own timeout").is_err());
    }
}
