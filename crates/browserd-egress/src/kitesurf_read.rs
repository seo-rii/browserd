//! A single HTTP hop for an authenticated reader. The in-process proxy endpoint
//! is bound to an active route claim, so it cannot reconnect to a recycled port.
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty};
use hyper::body::Body;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, crypto::aws_lc_rs, pki_types::ServerName};
use tokio_util::sync::CancellationToken;

use crate::{
    AcceptedIngressHandler, AcceptedRouteIngress, BoxedEgressIo, CanonicalUrl, MonotonicMillis,
    RouteClaim, RouteRegistry,
};

const MAX_HOP: Duration = Duration::from_secs(10);
const MAX_HEAD: usize = 32 * 1024;
const MAX_HEADERS: usize = 96;
const MAX_BODY: usize = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum KitesurfReadError {
    #[error("unavailable egress grant")]
    Grant,
    #[error("request outside read grant")]
    Request,
    #[error("egress deadline expired")]
    Expired,
    #[error("egress policy or transport rejected the request")]
    Transport,
    #[error("invalid or oversized origin response")]
    Response,
}

/// A local capability. Issued exclusively by the trusted attachment manager
/// after checking its own tenant, active receipt and route binding.
#[derive(Clone)]
pub struct KitesurfReadGrant {
    registry: RouteRegistry,
    claim: RouteClaim,
    handler: Arc<dyn AcceptedIngressHandler>,
    origin: CanonicalUrl,
    expires_at: MonotonicMillis,
    revoked: CancellationToken,
    tls: Option<TlsConnector>,
}

impl KitesurfReadGrant {
    pub(crate) fn new(
        registry: RouteRegistry,
        claim: RouteClaim,
        handler: Arc<dyn AcceptedIngressHandler>,
        origin: CanonicalUrl,
        expires_at: MonotonicMillis,
    ) -> Result<Self, KitesurfReadError> {
        if !matches!(origin.scheme(), "http" | "https") || origin.wire_path_and_query() != "/" {
            return Err(KitesurfReadError::Request);
        }
        let tls = if origin.scheme() == "https" {
            let config =
                ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                    .with_safe_default_protocol_versions()
                    .map_err(|_| KitesurfReadError::Transport)?
                    .with_platform_verifier()
                    .map_err(|_| KitesurfReadError::Transport)?
                    .with_no_client_auth();
            Some(TlsConnector::from(Arc::new(config)))
        } else {
            None
        };
        Ok(Self {
            registry,
            claim,
            handler,
            origin,
            expires_at,
            revoked: CancellationToken::new(),
            tls,
        })
    }

    /// Renewal of the underlying route never extends a capability already issued.
    pub fn remaining_lifetime(&self) -> Duration {
        let now = self.registry.clock().now();
        if self.revoked.is_cancelled() || self.registry.binding(&self.claim, now).is_err() {
            return Duration::ZERO;
        }
        Duration::from_millis(self.expires_at.value().saturating_sub(now.value()))
    }

    /// Stops in-flight and future reads through every clone of this grant.
    pub fn revoke(&self) {
        self.revoked.cancel();
    }

    /// Dispatches at most one GET/HEAD through the existing egress data plane.
    /// The authority-selected deadline covers DNS, connection, TLS and the
    /// entire bounded response. Redirects are returned to the policy host.
    pub async fn forward(
        &self,
        method: Method,
        url: &str,
        headers: HeaderMap,
        deadline: Instant,
    ) -> Result<Response<Bytes>, KitesurfReadError> {
        if self.revoked.is_cancelled() {
            return Err(KitesurfReadError::Grant);
        }
        if url.len() > 8192 || !matches!(method, Method::GET | Method::HEAD) {
            return Err(KitesurfReadError::Request);
        }
        let url = CanonicalUrl::parse(url).map_err(|_| KitesurfReadError::Request)?;
        if url.scheme() != self.origin.scheme()
            || url.host() != self.origin.host()
            || url.port() != self.origin.port()
            || headers.contains_key(header::UPGRADE)
            || !bounded_headers(&headers)
            || headers.contains_key(header::TRANSFER_ENCODING)
            || headers
                .get_all(header::CONTENT_LENGTH)
                .iter()
                .any(|v| v != "0")
        {
            return Err(KitesurfReadError::Request);
        }
        let headers = end_to_end(headers).ok_or(KitesurfReadError::Request)?;
        let start = Instant::now();
        let (guard, now) = self
            .registry
            .begin_live_ingress(&self.claim)
            .map_err(|_| KitesurfReadError::Grant)?;
        let lifetime = self.expires_at.value().saturating_sub(now.value());
        let deadline = deadline.min(start + MAX_HOP.min(Duration::from_millis(lifetime)));
        if Instant::now() >= deadline {
            return Err(KitesurfReadError::Expired);
        }
        let cancelled = guard.cancellation_token();
        let (client, proxy) = tokio::io::duplex(16 * 1024);
        let ingress = AcceptedRouteIngress::in_process(
            proxy,
            crate::ingress::ReadHopFence {
                deadline,
                revoked: self.revoked.clone(),
            },
            guard,
            now,
        );
        let transfer = self.handler.handle(ingress);
        let request = self.exchange(client, method, &url, headers);
        tokio::pin!(request);
        let work = async {
            tokio::select! {
                biased;
                result = transfer => {
                    result.map_err(|_| KitesurfReadError::Transport)?;
                    request.await
                }
                response = &mut request => response,
            }
        };
        tokio::select! {
            biased;
            () = self.revoked.cancelled() => Err(KitesurfReadError::Grant),
            () = cancelled.cancelled() => Err(KitesurfReadError::Grant),
            () = tokio::time::sleep_until(deadline) => Err(KitesurfReadError::Expired),
            response = work => response,
        }
    }

    async fn exchange(
        &self,
        mut socket: DuplexStream,
        method: Method,
        url: &CanonicalUrl,
        mut headers: HeaderMap,
    ) -> Result<Response<Bytes>, KitesurfReadError> {
        let host = if url.host().contains(':') {
            format!("[{}]", url.host())
        } else {
            url.host().to_owned()
        };
        let authority = format!("{host}:{}", url.port());
        let (socket, target): (BoxedEgressIo, String) = if let Some(tls) = &self.tls {
            let connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            socket
                .write_all(connect.as_bytes())
                .await
                .map_err(|_| KitesurfReadError::Transport)?;
            // This is a private duplex connected directly to DataPlane, whose
            // tunnel acknowledgement has exactly these bytes.
            const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
            let mut ack = [0; ESTABLISHED.len()];
            socket
                .read_exact(&mut ack)
                .await
                .map_err(|_| KitesurfReadError::Transport)?;
            if ack != ESTABLISHED {
                return Err(KitesurfReadError::Transport);
            }
            let name = ServerName::try_from(url.host().to_owned())
                .map_err(|_| KitesurfReadError::Request)?;
            let tls = tls
                .connect(name, socket)
                .await
                .map_err(|_| KitesurfReadError::Transport)?;
            (Box::new(tls), url.wire_path_and_query().to_owned())
        } else {
            (
                Box::new(socket),
                format!("http://{authority}{}", url.wire_path_and_query()),
            )
        };
        let host_header = if url.is_default_port() {
            &host
        } else {
            &authority
        };
        headers.insert(
            header::HOST,
            host_header
                .parse()
                .map_err(|_| KitesurfReadError::Request)?,
        );
        headers.insert(header::CONNECTION, http::HeaderValue::from_static("close"));
        let mut req = Request::builder()
            .method(method)
            .uri(target)
            .body(Empty::<Bytes>::new())
            .map_err(|_| KitesurfReadError::Request)?;
        *req.headers_mut() = headers;
        let (mut send, driver) = http1::Builder::new()
            .max_headers(MAX_HEADERS)
            .max_buf_size(MAX_HEAD)
            .handshake(TokioIo::new(socket))
            .await
            .map_err(|_| KitesurfReadError::Transport)?;
        let reply = async {
            let reply = send
                .send_request(req)
                .await
                .map_err(|_| KitesurfReadError::Transport)?;
            let (mut parts, mut body) = reply.into_parts();
            if parts.status == StatusCode::SWITCHING_PROTOCOLS
                || !bounded_headers(&parts.headers)
                || body.size_hint().lower() > MAX_BODY as u64
            {
                return Err(KitesurfReadError::Response);
            }
            parts.headers = end_to_end(parts.headers).ok_or(KitesurfReadError::Response)?;
            let mut bytes = Vec::new();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|_| KitesurfReadError::Response)?;
                if let Ok(chunk) = frame.into_data() {
                    if chunk.len() > MAX_BODY - bytes.len() {
                        return Err(KitesurfReadError::Response);
                    }
                    bytes.extend_from_slice(&chunk);
                }
            }
            Ok(Response::from_parts(parts, Bytes::from(bytes)))
        };
        tokio::pin!(reply);
        tokio::select! {
            result = &mut reply => result,
            result = driver => {
                result.map_err(|_| KitesurfReadError::Transport)?;
                reply.await
            }
        }
    }
}

fn bounded_headers(headers: &HeaderMap) -> bool {
    headers.len() <= MAX_HEADERS
        && headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.len() + 4)
            .sum::<usize>()
            <= MAX_HEAD
}

fn end_to_end(mut headers: HeaderMap) -> Option<HeaderMap> {
    let mut named = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        for name in value.to_str().ok()?.split(',') {
            named.push(HeaderName::from_bytes(name.trim().as_bytes()).ok()?);
        }
    }
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    Some(headers)
}
