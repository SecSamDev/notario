//! Real client addresses behind a reverse proxy.
//!
//! - HTTPS behind a TLS-passthrough proxy (nginx `stream` + `proxy_protocol on`): the proxy
//!   sends a PROXY protocol v1 header before the TLS handshake; [`ProxyProtocolAcceptor`]
//!   reads it and attaches the client address to every request on that connection.
//! - Plain HTTP behind a proxy: `X-Real-IP` / `X-Forwarded-For`, honoured only when the TCP
//!   peer is in `proxy.trusted`.
//!
//! [`client_ip_layer`] resolves the address into a [`ClientIp`] request extension and writes
//! one access-log line per request.

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// An IP network such as `172.16.0.0/12` or `::1/128`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl std::str::FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = ip.trim().parse().map_err(|_| format!("invalid IP in '{s}'"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => {
                p.trim().parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(|| format!("invalid prefix in '{s}'"))?
            }
            None => max,
        };
        Ok(Cidr { addr, prefix })
    }
}

impl Cidr {
    /// Every address in `other` is also in `self`.
    pub fn covers(&self, other: &Cidr) -> bool {
        self.addr.is_ipv4() == other.addr.is_ipv4() && self.prefix <= other.prefix && self.contains(other.addr)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) are treated as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Trusted proxy networks.
#[derive(Debug, Clone, Default)]
pub struct Trusted(Arc<Vec<Cidr>>);

impl Trusted {
    pub fn parse(items: &[String]) -> anyhow::Result<Self> {
        let v =
            items.iter().map(|s| s.parse::<Cidr>().map_err(anyhow::Error::msg)).collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Trusted(Arc::new(v)))
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|c| c.contains(ip))
    }
}

/// Client address announced by a PROXY protocol header for this connection.
#[derive(Debug, Clone, Copy)]
pub struct ProxiedAddr(pub IpAddr);

/// The resolved client address of a request.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl std::fmt::Display for ClientIp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl ClientIp {
    /// The client address attached by [`client_ip_layer`], if any.
    pub fn of(parts: &axum::http::request::Parts) -> Option<IpAddr> {
        parts.extensions.get::<ClientIp>().map(|c| c.0)
    }
}

/// Extractor for the client address; never rejects.
#[derive(Debug, Clone, Copy)]
pub struct MaybeClientIp(pub Option<IpAddr>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for MaybeClientIp {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut axum::http::request::Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(MaybeClientIp(ClientIp::of(parts)))
    }
}

/// Parse a PROXY protocol v1 line (without the trailing CRLF). Returns the source address,
/// or `None` for `PROXY UNKNOWN` (e.g. a health check made by the proxy itself).
pub fn parse_proxy_v1(line: &str) -> Result<Option<IpAddr>, String> {
    let mut parts = line.split(' ');
    if parts.next() != Some("PROXY") {
        return Err("missing PROXY protocol header".into());
    }
    match parts.next() {
        Some("UNKNOWN") => Ok(None),
        Some(fam @ ("TCP4" | "TCP6")) => {
            let src: IpAddr =
                parts.next().ok_or("PROXY header without source")?.parse().map_err(|_| "bad source address")?;
            let dst: IpAddr = parts
                .next()
                .ok_or("PROXY header without destination")?
                .parse()
                .map_err(|_| "bad destination address")?;
            let sport: u16 =
                parts.next().ok_or("PROXY header without source port")?.parse().map_err(|_| "bad source port")?;
            let dport: u16 = parts
                .next()
                .ok_or("PROXY header without destination port")?
                .parse()
                .map_err(|_| "bad destination port")?;
            let _ = (sport, dport);
            if parts.next().is_some() {
                return Err("trailing data in PROXY header".into());
            }
            if (fam == "TCP4") != (src.is_ipv4() && dst.is_ipv4()) {
                return Err("PROXY header address family mismatch".into());
            }
            Ok(Some(src))
        }
        _ => Err("unsupported PROXY header (only v1 TCP4/TCP6/UNKNOWN)".into()),
    }
}

/// Read a PROXY v1 header byte by byte, so nothing after it is consumed.
async fn read_proxy_v1(stream: &mut TcpStream) -> io::Result<Option<IpAddr>> {
    const MAX: usize = 107; // spec maximum including CRLF
    let mut buf = Vec::with_capacity(MAX);
    loop {
        let b = stream.read_u8().await?;
        buf.push(b);
        if buf.ends_with(b"\r\n") {
            break;
        }
        if buf.len() >= MAX || (buf.len() <= 6 && !b"PROXY ".starts_with(&buf)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "connection did not start with a PROXY protocol v1 header",
            ));
        }
    }
    let line = std::str::from_utf8(&buf[..buf.len() - 2])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-ASCII PROXY header"))?;
    parse_proxy_v1(line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Inner acceptor for the HTTPS listener: requires a PROXY v1 header from a trusted peer and
/// attaches the announced client address to the connection's requests.
#[derive(Clone)]
pub struct ProxyProtocolAcceptor {
    pub trusted: Trusted,
}

impl<S> axum_server::accept::Accept<TcpStream, S> for ProxyProtocolAcceptor
where
    S: Send + 'static,
{
    type Stream = TcpStream;
    type Service = tower_http::add_extension::AddExtension<S, Option<ProxiedAddr>>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, mut stream: TcpStream, service: S) -> Self::Future {
        let trusted = self.trusted.clone();
        Box::pin(async move {
            let peer = stream.peer_addr()?;
            if !trusted.contains(peer.ip()) {
                tracing::warn!(peer = %peer, "rejected connection: PROXY protocol is required and the peer is not in proxy.trusted");
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "untrusted peer"));
            }
            let src = match tokio::time::timeout(std::time::Duration::from_secs(5), read_proxy_v1(&mut stream)).await {
                Ok(Ok(src)) => src,
                Ok(Err(e)) => {
                    tracing::warn!(peer = %peer, "rejected connection: {e}");
                    return Err(e);
                }
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out waiting for PROXY header")),
            };
            Ok((stream, tower_http::add_extension::AddExtension::new(service, src.map(ProxiedAddr))))
        })
    }
}

/// Header value as an IP: `X-Real-IP`, else the left-most `X-Forwarded-For` entry.
fn forwarded_ip(headers: &axum::http::HeaderMap) -> Option<IpAddr> {
    let real = headers.get("x-real-ip").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse().ok());
    real.or_else(|| {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse().ok())
    })
}

/// Resolve the client address of a request.
pub fn resolve(req: &Request, trusted: &Trusted) -> Option<IpAddr> {
    if let Some(Some(ProxiedAddr(ip))) = req.extensions().get::<Option<ProxiedAddr>>() {
        return Some(*ip);
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| canonical(c.0.ip()))?;
    if trusted.contains(peer)
        && let Some(ip) = forwarded_ip(req.headers())
    {
        return Some(canonical(ip));
    }
    Some(peer)
}

/// Middleware: attach [`ClientIp`] and write an access-log line.
pub async fn client_ip_layer(State(trusted): State<Trusted>, mut req: Request, next: Next) -> Response {
    let ip = resolve(&req, &trusted);
    if let Some(ip) = ip {
        req.extensions_mut().insert(ClientIp(ip));
    }
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let start = Instant::now();
    let resp = next.run(req).await;
    let client = ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into());
    let status = resp.status().as_u16();
    let ms = start.elapsed().as_millis();
    crate::metrics::inc(
        "notario_http_requests_total",
        &[("area", crate::metrics::area(&path)), ("code", crate::metrics::status_class(status))],
    );
    if path.starts_with("/static/") || path == "/health" {
        tracing::debug!(target: "access", %client, %method, %path, status, ms);
    } else {
        tracing::info!(target: "access", %client, %method, %path, status, ms);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr() {
        let c: Cidr = "172.16.0.0/12".parse().unwrap();
        assert!(c.contains("172.20.0.1".parse().unwrap()));
        assert!(!c.contains("172.32.0.1".parse().unwrap()));
        assert!(c.contains("::ffff:172.18.0.1".parse().unwrap()));
        let l: Cidr = "::1".parse().unwrap();
        assert!(l.contains("::1".parse().unwrap()));
        assert!(!l.contains("127.0.0.1".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn proxy_v1() {
        assert_eq!(
            parse_proxy_v1("PROXY TCP4 10.1.2.3 10.0.0.2 51234 443").unwrap(),
            Some("10.1.2.3".parse().unwrap())
        );
        assert_eq!(parse_proxy_v1("PROXY TCP6 fd00::5 fd00::1 1 443").unwrap(), Some("fd00::5".parse().unwrap()));
        assert_eq!(parse_proxy_v1("PROXY UNKNOWN").unwrap(), None);
        assert!(parse_proxy_v1("GET / HTTP/1.1").is_err());
        assert!(parse_proxy_v1("PROXY TCP4 fd00::5 10.0.0.1 1 443").is_err());
        assert!(parse_proxy_v1("PROXY TCP4 10.1.2.3 10.0.0.1 1").is_err());
    }

    #[tokio::test]
    async fn reads_header_without_consuming_payload() {
        use tokio::io::AsyncWriteExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(b"PROXY TCP4 192.0.2.7 10.0.0.1 4000 443\r\n\x16\x03\x01payload").await.unwrap();
        });
        let (mut s, _) = l.accept().await.unwrap();
        assert_eq!(read_proxy_v1(&mut s).await.unwrap(), Some("192.0.2.7".parse().unwrap()));
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"\x16\x03\x01payload");
    }

    #[tokio::test]
    async fn rejects_plain_tls() {
        use tokio::io::AsyncWriteExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(b"\x16\x03\x01\x02\x00\x01\x00").await.unwrap();
        });
        let (mut s, _) = l.accept().await.unwrap();
        assert!(read_proxy_v1(&mut s).await.is_err());
    }
}
