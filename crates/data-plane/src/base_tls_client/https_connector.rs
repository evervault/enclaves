//! Minimal HTTPS connector for hyper 0.14 built on tokio-rustls.
//!
//! This replaces `hyper-rustls` 0.24, the last release that supports hyper 0.14,
//! because it depends on rustls 0.21 and ring. It covers only what the
//! healthcheck agent needs: HTTPS only, with ALPN negotiation of HTTP/2 and HTTP/1.1.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper::client::connect::{Connected, Connection};
use hyper::client::HttpConnector;
use hyper::service::Service;
use hyper::Uri;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::TlsConnector;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone)]
pub struct HttpsConnector {
    http: HttpConnector,
    tls: TlsConnector,
}

impl HttpsConnector {
    /// Build a connector from a TLS client config. ALPN is set to offer HTTP/2 and HTTP/1.1.
    pub fn new(mut tls_config: ClientConfig) -> Self {
        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        Self {
            http,
            tls: TlsConnector::from(Arc::new(tls_config)),
        }
    }
}

impl Service<Uri> for HttpsConnector {
    type Response = HttpsStream;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let mut http = self.http.clone();
        let tls = self.tls.clone();
        Box::pin(async move {
            if dst.scheme() != Some(&hyper::http::uri::Scheme::HTTPS) {
                return Err(io::Error::other("HTTPS is required").into());
            }
            let host = dst
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing host"))?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            let server_name = ServerName::try_from(host)?;
            let tcp = http.call(dst).await?;
            let tls_stream = tls.connect(server_name, tcp).await?;
            Ok(HttpsStream(tls_stream))
        })
    }
}

pub struct HttpsStream(TlsStream<TcpStream>);

impl Connection for HttpsStream {
    fn connected(&self) -> Connected {
        let (tcp, session) = self.0.get_ref();
        let connected = tcp.connected();
        if session.alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

impl AsyncRead for HttpsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

#[cfg(all(test, feature = "tls_termination"))]
mod tests {
    use super::*;
    use crate::base_tls_client::{
        tls_client_config::get_tls_client_config, OpenServerCertVerifier,
    };
    use crate::server::e2e_support::seed_enclave_context;
    use crate::server::tls::test_certs::test_tls_acceptor;
    use hyper::{Body, Client, Response};
    use serial_test::serial;
    use tokio::net::TcpListener;

    fn test_client() -> Client<HttpsConnector, Body> {
        let config = get_tls_client_config(Arc::new(OpenServerCertVerifier));
        Client::builder().build(HttpsConnector::new(config))
    }

    #[tokio::test]
    #[serial]
    async fn sends_request_over_tls() {
        seed_enclave_context();
        let acceptor = test_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let service = hyper::service::service_fn(|_req| async {
                Ok::<_, hyper::Error>(Response::new(Body::from("healthy")))
            });
            hyper::server::conn::Http::new()
                .serve_connection(tls, service)
                .await
                .unwrap();
        });

        let uri: Uri = format!("https://localhost:{port}/health").parse().unwrap();
        let response = test_client().get(uri).await.unwrap();
        assert!(response.status().is_success());
        let body = hyper::body::to_bytes(response.into_body()).await.unwrap();
        assert_eq!(&body[..], b"healthy");
    }

    #[tokio::test]
    async fn rejects_plain_http() {
        let uri: Uri = "http://localhost:1/health".parse().unwrap();
        assert!(test_client().get(uri).await.is_err());
    }
}
