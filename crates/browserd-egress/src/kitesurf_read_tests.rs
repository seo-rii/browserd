//! Exercises the installed route and its real data plane with a test-owned destination.
use super::{binding, daemon_epoch, digest, fence, listener};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use browserd_core::TenantId;
use http::{HeaderMap, Method, StatusCode, header};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

use crate::{
    ActiveAttachmentReceipt, AttachmentManager, BoxedEgressIo, CanonicalUrl, Connector, DataPlane,
    DataPlaneError, DnsResolution, InspectedSocketAddr, KitesurfReadError, KitesurfReadGrant,
    Resolver, RouteRegistry, TcpConnector,
};

const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const ORIGIN: &str = "http://fixture.test";
const HTTP_URL: &str = "http://fixture.test/doc?part=2";

struct FixedDns(Ipv4Addr);
#[async_trait]
impl Resolver for FixedDns {
    async fn resolve(&self, host: &str) -> Result<DnsResolution, DataPlaneError> {
        Ok(DnsResolution::new(host, [IpAddr::V4(self.0)]))
    }
}

struct FixtureConnector {
    local: SocketAddr,
    connections: Arc<AtomicUsize>,
}
#[async_trait]
impl Connector for FixtureConnector {
    async fn connect(&self, peer: InspectedSocketAddr) -> Result<BoxedEgressIo, DataPlaneError> {
        assert_eq!(peer.as_socket_addr(), SocketAddr::from((PUBLIC, 80)));
        self.connections.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(TcpStream::connect(self.local).await?))
    }
}

async fn installed(
    resolver: impl Resolver,
    connector: impl Connector,
) -> (AttachmentManager, ActiveAttachmentReceipt, TenantId) {
    let routes = RouteRegistry::new(Duration::from_secs(60));
    let handler = DataPlane::new(routes.clone(), resolver, connector, Default::default())
        .expect("valid data plane");
    let manager = AttachmentManager::with_registry(daemon_epoch(), routes, Arc::new(handler));
    let fence = fence(81);
    let prepared = manager.prepare(fence.clone(), digest(4)).expect("prepare");
    let binding = binding(&manager, &fence, Duration::from_secs(30));
    let tenant = binding.tenant_id().clone();
    let active = manager
        .install(&prepared, binding, listener().1)
        .await
        .expect("install");
    (manager, active, tenant)
}

async fn fixture(
    dns: Ipv4Addr,
) -> (
    AttachmentManager,
    ActiveAttachmentReceipt,
    KitesurfReadGrant,
    TcpListener,
    Arc<AtomicUsize>,
) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("test listener");
    let connections = Arc::new(AtomicUsize::new(0));
    let connector = FixtureConnector {
        local: listener.local_addr().expect("fixture address"),
        connections: connections.clone(),
    };
    let (manager, active, tenant) = installed(FixedDns(dns), connector).await;
    let origin = CanonicalUrl::parse(ORIGIN).expect("origin");
    assert!(matches!(
        manager.kitesurf_read_grant(&active, &TenantId::new(), origin.clone()),
        Err(KitesurfReadError::Grant)
    ));
    let grant = manager
        .kitesurf_read_grant(&active, &tenant, origin)
        .expect("issue");
    (manager, active, grant, listener, connections)
}

async fn read_head(stream: TcpStream) -> (TcpStream, String) {
    let mut input = BufReader::new(stream);
    let mut head = String::new();
    loop {
        let n = input
            .read_line(&mut head)
            .await
            .expect("read origin request");
        assert!(
            n > 0 && head.len() <= 32768,
            "origin received bounded headers"
        );
        if head.ends_with("\r\n\r\n") {
            break;
        }
    }
    (input.into_inner(), head)
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

#[tokio::test]
async fn read_hop_validates_request_and_returns_one_redirect_without_following() {
    let (_manager, _, grant, listener, count) = fixture(PUBLIC).await;
    for (method, url) in [
        (Method::POST, HTTP_URL),
        (Method::GET, "https://fixture.test"),
        (Method::GET, "http://other.test"),
        (Method::GET, "http://fixture.test:81/"),
    ] {
        assert!(matches!(
            grant
                .forward(method, url, HeaderMap::new(), deadline())
                .await,
            Err(KitesurfReadError::Request)
        ));
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        header::PROXY_AUTHORIZATION,
        "private".parse().expect("header"),
    );
    headers.insert(header::CONNECTION, "x-private".parse().expect("header"));
    headers.insert("x-private", "private".parse().expect("header"));
    headers.insert(header::HOST, "other.test".parse().expect("header"));
    let origin = async {
        let (stream, _) = listener.accept().await.expect("accept");
        let (mut stream, head) = read_head(stream).await;
        let head = head.to_ascii_lowercase();
        assert!(head.starts_with("get /doc?part=2 http/1.1\r\n"), "{head}");
        assert!(head.contains("\r\nhost: fixture.test\r\n"), "{head}");
        assert!(!head.contains("private"));
        stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://another.test/\r\nSet-Cookie: seen=1\r\nContent-Length: 3\r\nConnection: close, x-hop\r\nX-Hop: hidden\r\n\r\none").await.expect("reply");
    };
    let (response, ()) = tokio::join!(
        grant.forward(Method::GET, HTTP_URL, headers, deadline()),
        origin
    );
    let response = response.expect("one-hop response");
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers()[header::LOCATION],
        "https://another.test/"
    );
    assert_eq!(response.headers()[header::SET_COOKIE], "seen=1");
    assert!(!response.headers().contains_key("x-hop"));
    assert_eq!(response.body().as_ref(), b"one");
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn read_hop_head_has_empty_body_and_preserves_representation_length() {
    let (_manager, _, grant, listener, _) = fixture(PUBLIC).await;
    let origin = async {
        let (stream, _) = listener.accept().await.expect("accept");
        let (mut stream, head) = read_head(stream).await;
        assert!(head.starts_with("HEAD "));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5000000\r\n\r\n")
            .await
            .expect("reply");
    };
    let (response, ()) = tokio::join!(
        grant.forward(Method::HEAD, HTTP_URL, HeaderMap::new(), deadline()),
        origin
    );
    let response = response.expect("HEAD response");
    assert!(response.body().is_empty());
    assert_eq!(response.headers()[header::CONTENT_LENGTH], "5000000");
}

#[tokio::test]
async fn read_hop_denies_private_dns_expired_deadline_and_revoked_route_before_connect() {
    let (manager, active, grant, listener, count) = fixture(Ipv4Addr::LOCALHOST).await;
    assert!(matches!(
        grant
            .forward(Method::GET, HTTP_URL, HeaderMap::new(), deadline())
            .await,
        Err(KitesurfReadError::Transport)
    ));
    assert!(matches!(
        grant
            .forward(Method::GET, HTTP_URL, HeaderMap::new(), Instant::now())
            .await,
        Err(KitesurfReadError::Expired)
    ));
    manager.revoke(&active).await.expect("release");
    assert!(matches!(
        grant
            .forward(Method::GET, HTTP_URL, HeaderMap::new(), deadline())
            .await,
        Err(KitesurfReadError::Grant)
    ));
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn read_hop_revocation_interrupts_a_partially_received_body() {
    let (_manager, _, grant, listener, count) = fixture(PUBLIC).await;
    let end = grant.clone();
    let origin = async {
        let (stream, _) = listener.accept().await.expect("accept");
        let (mut stream, _) = read_head(stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npart")
            .await
            .expect("reply");
        end.revoke();
    };
    let (response, ()) = tokio::join!(
        grant.forward(Method::GET, HTTP_URL, HeaderMap::new(), deadline()),
        origin
    );
    assert!(matches!(response, Err(KitesurfReadError::Grant)));
    assert_eq!(grant.remaining_lifetime(), Duration::ZERO);
    assert!(matches!(
        grant
            .forward(Method::GET, HTTP_URL, HeaderMap::new(), deadline())
            .await,
        Err(KitesurfReadError::Grant)
    ));
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
#[ignore = "requires scripts/kitesurf/qualify-read-tls.sh isolated network and test CA"]
async fn read_hop_certifies_original_hostname_on_the_policy_selected_socket() {
    // Refuse to run unless the fixture address actually belongs to this host.
    let _guard = TcpListener::bind((PUBLIC, 0))
        .await
        .expect("use the qualification script");
    let (manager, active, tenant) = installed(crate::TokioResolver, TcpConnector).await;
    let private_destination = TcpListener::bind((Ipv4Addr::LOCALHOST, 443))
        .await
        .expect("private destination");
    for host in ["fixture.test", "wrong-name.test", "private.test"] {
        let url = format!("https://{host}/");
        let grant = manager
            .kitesurf_read_grant(&active, &tenant, CanonicalUrl::parse(&url).expect("origin"))
            .expect("grant");
        let response = grant
            .forward(Method::GET, &url, HeaderMap::new(), deadline())
            .await;
        if host == "fixture.test" {
            assert_eq!(
                response.expect("certificate and SNI match").body().as_ref(),
                b"pinned"
            );
        } else {
            assert!(matches!(response, Err(KitesurfReadError::Transport)));
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(30), private_destination.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn read_hop_rejects_oversized_announced_body_without_waiting_for_it() {
    let (_manager, _, grant, listener, _) = fixture(PUBLIC).await;
    let origin = async {
        let (stream, _) = listener.accept().await.expect("accept");
        let (mut stream, _) = read_head(stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4194305\r\n\r\n")
            .await
            .expect("oversized response head");
        // Keep the peer alive past header processing, without sending a body.
        tokio::time::sleep(Duration::from_millis(30)).await;
    };
    let (response, ()) = tokio::join!(
        grant.forward(Method::GET, HTTP_URL, HeaderMap::new(), deadline()),
        origin
    );
    assert!(matches!(response, Err(KitesurfReadError::Response)));
}

#[tokio::test]
async fn read_hop_deadline_cancels_unfinished_dns_without_opening_a_socket() {
    struct WaitingDns;
    #[async_trait]
    impl Resolver for WaitingDns {
        async fn resolve(&self, _host: &str) -> Result<DnsResolution, DataPlaneError> {
            std::future::pending().await
        }
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("fixture");
    let connections = Arc::new(AtomicUsize::new(0));
    let connector = FixtureConnector {
        local: listener.local_addr().expect("address"),
        connections: connections.clone(),
    };
    let (manager, active, tenant) = installed(WaitingDns, connector).await;
    let grant = manager
        .kitesurf_read_grant(
            &active,
            &tenant,
            CanonicalUrl::parse(ORIGIN).expect("origin"),
        )
        .expect("grant");
    let deadline = Instant::now() + Duration::from_millis(20);
    assert!(matches!(
        grant
            .forward(Method::GET, HTTP_URL, HeaderMap::new(), deadline)
            .await,
        Err(KitesurfReadError::Expired)
    ));
    assert_eq!(connections.load(Ordering::SeqCst), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn read_hop_route_quota_aborts_an_eof_delimited_response() {
    let (_manager, _, grant, listener, _) = fixture(PUBLIC).await;
    let origin = async {
        let (stream, _) = listener.accept().await.expect("accept");
        let (mut stream, _) = read_head(stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            .await
            .expect("head");
        stream
            .write_all(&[b'x'; 10_000])
            .await
            .expect("body exceeds 8192-byte route quota");
    };
    let (reply, ()) = tokio::join!(
        grant.forward(Method::GET, HTTP_URL, HeaderMap::new(), deadline()),
        origin
    );
    assert!(matches!(reply, Err(KitesurfReadError::Transport)));
}

#[tokio::test]
async fn read_hop_keeps_http1_request_stream_open_until_the_origin_replies() {
    let (_manager, _, grant, listener, _) = fixture(PUBLIC).await;
    let hits = AtomicUsize::new(0);
    let hit_counter = &hits;
    let service =
        hyper::service::service_fn(|request: http::Request<hyper::body::Incoming>| async move {
            // The origin needs the request connection to stay live while it computes its response.
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(request.uri(), "/doc?part=2");
            hit_counter.fetch_add(1, Ordering::SeqCst);
            Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Full::new(
                bytes::Bytes::from_static(b"one hop"),
            )))
        });
    let origin = async {
        let (stream, _) = listener.accept().await.expect("accept");
        hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
            .await
    };
    let (reply, origin) = tokio::join!(
        grant.forward(Method::GET, HTTP_URL, HeaderMap::new(), deadline()),
        origin
    );
    origin.expect("HTTP/1.1 origin finished its response");
    assert_eq!(
        reply.expect("full HTTP/1.1 response").body().as_ref(),
        b"one hop"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn session_post_forwards_the_exact_bounded_body_once() {
    use tokio::io::AsyncReadExt;
    let (manager, _, pinned, destination, connections) = fixture(PUBLIC).await;
    let body = bytes::Bytes::from_static(b"form=value");
    assert!(
        pinned
            .forward_with_body(
                Method::POST,
                HTTP_URL,
                HeaderMap::new(),
                body.clone(),
                deadline()
            )
            .await
            .is_err()
    );
    let fence = fence(82);
    let binding = binding(&manager, &fence, Duration::from_secs(30));
    let session = manager
        .kitesurf_session_grant(fence, binding)
        .expect("session");
    let server = tokio::spawn(async move {
        let (stream, _) = destination.accept().await.expect("origin accept");
        let mut input = BufReader::new(stream);
        let mut line = String::new();
        input.read_line(&mut line).await.expect("request line");
        assert!(line.starts_with("POST "));
        let mut length = None;
        loop {
            line.clear();
            input.read_line(&mut line).await.expect("header");
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = Some(value.trim().parse::<usize>().expect("body length"));
            }
        }
        assert_eq!(length, Some(10));
        let mut bytes = [0; 10];
        input.read_exact(&mut bytes).await.expect("read body");
        assert_eq!(&bytes, b"form=value");
        input
            .get_mut()
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("reply");
    });
    let response = session
        .forward_with_body(Method::POST, HTTP_URL, HeaderMap::new(), body, deadline())
        .await
        .expect("form response");
    assert_eq!(response.status(), StatusCode::CREATED);
    server.await.expect("origin");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    assert!(session.finish_session());
}
