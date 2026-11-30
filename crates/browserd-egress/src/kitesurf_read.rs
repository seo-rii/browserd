//! A single HTTP hop for an authenticated reader. The in-process proxy endpoint
//! is bound to an active route claim, so it cannot reconnect to a recycled port.
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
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
const MAX_REQUEST_BODY: usize = 1024 * 1024;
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
    fixed: Option<(CanonicalUrl, MonotonicMillis)>,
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
        Self::with_scope(registry, claim, handler, Some((origin, expires_at)))
    }

    pub(crate) fn with_scope(
        registry: RouteRegistry,
        claim: RouteClaim,
        handler: Arc<dyn AcceptedIngressHandler>,
        fixed: Option<(CanonicalUrl, MonotonicMillis)>,
    ) -> Result<Self, KitesurfReadError> {
        let tls = if fixed
            .as_ref()
            .is_none_or(|(origin, _)| origin.scheme() == "https")
        {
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
            fixed,
            revoked: CancellationToken::new(),
            tls,
        })
    }

    /// Attached fixture grants retain their original expiry. A worker may renew its own session grant.
    pub fn remaining_lifetime(&self) -> Duration {
        let now = self.registry.clock().now();
        let Ok(binding) = self.registry.binding(&self.claim, now) else {
            return Duration::ZERO;
        };
        if self.revoked.is_cancelled() {
            return Duration::ZERO;
        }
        let expires = self
            .fixed
            .as_ref()
            .map_or(binding.expires_at(), |(_, expiry)| *expiry);
        Duration::from_millis(expires.value().saturating_sub(now.value()))
    }

    /// Stops in-flight and future reads through every clone of this grant.
    pub fn revoke(&self) {
        self.revoked.cancel();
    }

    /// Session mode owns its route and can extend it only while the current lease lives.
    pub fn renew_session(&self, ttl: Duration) -> Result<(), KitesurfReadError> {
        if self.fixed.is_some() || self.remaining_lifetime().is_zero() {
            return Err(KitesurfReadError::Grant);
        }
        let now = self.registry.clock().now();
        let expires = u64::try_from(ttl.as_millis())
            .ok()
            .and_then(|ms| now.value().checked_add(ms))
            .ok_or(KitesurfReadError::Expired)?;
        self.registry
            .renew(&self.claim, now, MonotonicMillis::new(expires))
            .map_err(|_| KitesurfReadError::Grant)
    }

    /// Release only resources belonging to this exact in-process route after I/O drains.
    pub fn finish_session(&self) -> bool {
        self.revoke();
        self.fixed.is_none() && self.registry.finish_session_route(&self.claim)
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
        self.forward_with_body(method, url, headers, Bytes::new(), deadline)
            .await
    }

    pub async fn forward_with_body(
        &self,
        method: Method,
        url: &str,
        headers: HeaderMap,
        body: Bytes,
        deadline: Instant,
    ) -> Result<Response<Bytes>, KitesurfReadError> {
        if self.revoked.is_cancelled() {
            return Err(KitesurfReadError::Grant);
        }
        let readonly = matches!(method, Method::GET | Method::HEAD);
        if url.len() > 8192
            || body.len() > MAX_REQUEST_BODY
            || readonly && !body.is_empty()
            || !readonly
                && (self.fixed.is_some()
                    || !matches!(
                        method,
                        Method::POST
                            | Method::PUT
                            | Method::PATCH
                            | Method::DELETE
                            | Method::OPTIONS
                    ))
        {
            return Err(KitesurfReadError::Request);
        }
        let url = CanonicalUrl::parse(url).map_err(|_| KitesurfReadError::Request)?;
        if !matches!(url.scheme(), "http" | "https")
            || self.fixed.as_ref().is_some_and(|(origin, _)| {
                url.scheme() != origin.scheme()
                    || url.host() != origin.host()
                    || url.port() != origin.port()
            })
            || headers.contains_key(header::UPGRADE)
            || !bounded_headers(&headers)
            || headers.contains_key(header::TRANSFER_ENCODING)
            || headers.get_all(header::CONTENT_LENGTH).iter().count() > 1
            || headers.get(header::CONTENT_LENGTH).is_some_and(|value| {
                value
                    .to_str()
                    .ok()
                    .and_then(|len| len.parse::<usize>().ok())
                    != Some(body.len())
            })
        {
            return Err(KitesurfReadError::Request);
        }
        let mut headers = end_to_end(headers).ok_or(KitesurfReadError::Request)?;
        // Hyper frames the request from the exact body authorized on this hop.
        headers.remove(header::CONTENT_LENGTH);
        let start = Instant::now();
        let (guard, now) = self
            .registry
            .begin_live_ingress(&self.claim)
            .map_err(|_| KitesurfReadError::Grant)?;
        let deadline = deadline.min(start + MAX_HOP.min(self.remaining_lifetime()));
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
        let request = self.exchange(client, method, &url, headers, body);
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
        body: Bytes,
    ) -> Result<Response<Bytes>, KitesurfReadError> {
        let host = if url.host().contains(':') {
            format!("[{}]", url.host())
        } else {
            url.host().to_owned()
        };
        let authority = format!("{host}:{}", url.port());
        let (socket, target): (BoxedEgressIo, String) = if url.scheme() == "https" {
            let tls = self.tls.as_ref().ok_or(KitesurfReadError::Transport)?;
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
            .body(Full::new(body))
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
