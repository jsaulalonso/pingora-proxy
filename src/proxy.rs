//! Domain based HTTP reverse proxy built on Pingora.

use std::{
    collections::{HashMap, HashSet},
    net::{SocketAddr, ToSocketAddrs},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use log::{debug, warn};
use pingora::{
    Error, ErrorType, Result as PingoraResult,
    http::{RequestHeader, ResponseHeader},
    proxy::{ProxyHttp, Session},
    upstreams::peer::HttpPeer,
};

use crate::config::{RouteConfig, Upstream, parse_upstream};

const UPSTREAM_RESOLVE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct ResolvedAddr {
    at: Instant,
    addr: SocketAddr,
}

/// Caches the resolved upstream address. Reads are lock-free; when an entry
/// is stale the old address keeps being used while a background task refreshes
/// it (stale-while-revalidate).
#[derive(Debug)]
pub struct AddrCache {
    host: String,
    port: u16,
    current: ArcSwapOption<ResolvedAddr>,
    refreshing: AtomicBool,
}

impl AddrCache {
    fn new(host: &str, port: u16) -> Arc<Self> {
        let cache = Arc::new(Self {
            host: host.to_string(),
            port,
            current: ArcSwapOption::empty(),
            refreshing: AtomicBool::new(false),
        });
        // Seed the cache at startup: the first request does not pay for the
        // lookup and configuration typos show up in the logs.
        match (host, port).to_socket_addrs() {
            Ok(mut addrs) => {
                if let Some(addr) = addrs.next() {
                    cache.current.store(Some(Arc::new(ResolvedAddr {
                        at: Instant::now(),
                        addr,
                    })));
                }
            }
            Err(err) => warn!("could not resolve upstream {host}:{port} at startup: {err}"),
        }
        cache
    }

    async fn get(self: &Arc<Self>) -> Result<SocketAddr> {
        if let Some(resolved) = self.current.load_full() {
            if resolved.at.elapsed() < UPSTREAM_RESOLVE_TTL {
                return Ok(resolved.addr);
            }
            self.refresh_in_background();
            return Ok(resolved.addr);
        }
        let addr = self.resolve().await?;
        self.current.store(Some(Arc::new(ResolvedAddr {
            at: Instant::now(),
            addr,
        })));
        Ok(addr)
    }

    fn refresh_in_background(self: &Arc<Self>) {
        if self.refreshing.swap(true, Ordering::AcqRel) {
            return;
        }
        let cache = Arc::clone(self);
        tokio::spawn(async move {
            match cache.resolve().await {
                Ok(addr) => cache.current.store(Some(Arc::new(ResolvedAddr {
                    at: Instant::now(),
                    addr,
                }))),
                Err(err) => warn!(
                    "failed to refresh DNS for upstream {}:{}: {err:#}",
                    cache.host, cache.port
                ),
            }
            cache.refreshing.store(false, Ordering::Release);
        });
    }

    async fn resolve(&self) -> Result<SocketAddr> {
        let mut addrs = tokio::net::lookup_host((self.host.as_str(), self.port))
            .await
            .with_context(|| format!("resolving upstream {}:{}", self.host, self.port))?;
        addrs.next().with_context(|| {
            format!(
                "no addresses found for upstream {}:{}",
                self.host, self.port
            )
        })
    }
}

#[derive(Debug)]
pub struct RouteTarget {
    pub pattern: String,
    pub upstream: Upstream,
    addrs: Arc<AddrCache>,
    pub preserve_host: bool,
}

#[derive(Debug, Default)]
pub struct RouteTable {
    exact: HashMap<String, Arc<RouteTarget>>,
    /// (suffix with leading dot, target), longest suffix first. `*.example.com`
    /// is stored as `.example.com` and matches any depth of subdomain.
    wildcards: Vec<(String, Arc<RouteTarget>)>,
    catch_all: Option<Arc<RouteTarget>>,
}

impl RouteTable {
    pub fn build(routes: &[RouteConfig]) -> Result<Self> {
        let mut table = RouteTable::default();
        let mut seen = HashSet::new();
        for route in routes {
            let upstream = parse_upstream(&route.upstream, route.sni.as_deref())?;
            let addrs = AddrCache::new(&upstream.host, upstream.port);
            for pattern in &route.domains {
                let normalized = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
                if !seen.insert(normalized.clone()) {
                    bail!("duplicate domain pattern `{normalized}`");
                }
                let target = Arc::new(RouteTarget {
                    pattern: normalized.clone(),
                    upstream: upstream.clone(),
                    addrs: Arc::clone(&addrs),
                    preserve_host: route.preserve_host,
                });
                if normalized == "*" {
                    table.catch_all = Some(target);
                } else if let Some(suffix) = normalized.strip_prefix("*.") {
                    table.wildcards.push((format!(".{suffix}"), target));
                } else {
                    table.exact.insert(normalized, target);
                }
            }
        }
        // Most specific wildcard wins.
        table
            .wildcards
            .sort_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
        Ok(table)
    }

    /// Match an already normalized host against the route table.
    fn match_normalized(&self, host: &str) -> Option<Arc<RouteTarget>> {
        if let Some(target) = self.exact.get(host) {
            return Some(target.clone());
        }
        for (suffix, target) in &self.wildcards {
            if host.ends_with(suffix.as_str()) {
                return Some(target.clone());
            }
        }
        self.catch_all.clone()
    }
}

#[derive(Debug, Default)]
pub struct RequestCtx {
    host: String,
    route: Option<Arc<RouteTarget>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyMode {
    Route,
    RedirectToHttps,
}

pub struct DomainProxy {
    routes: Arc<RouteTable>,
    mode: ProxyMode,
    /// Scheme of the downstream connection, used for `X-Forwarded-Proto`.
    scheme: &'static str,
}

impl DomainProxy {
    pub fn new(routes: Arc<RouteTable>, mode: ProxyMode, scheme: &'static str) -> Self {
        Self {
            routes,
            mode,
            scheme,
        }
    }
}

#[async_trait]
impl ProxyHttp for DomainProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx::default()
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<bool> {
        let host = request_host(session.req_header());

        if self.mode == ProxyMode::RedirectToHttps {
            let Some(host) = host else {
                session.respond_error(400).await?;
                return Ok(true);
            };
            let path = session
                .req_header()
                .uri
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/");
            let location = format!("https://{host}{path}");
            ctx.host = host;
            let mut response = ResponseHeader::build(301, Some(2))?;
            response.insert_header("Location", location)?;
            session
                .write_response_header(Box::new(response), true)
                .await?;
            return Ok(true);
        }

        let Some(host) = host else {
            session.respond_error(400).await?;
            return Ok(true);
        };
        let route = self.routes.match_normalized(&host);
        ctx.host = host;
        match route {
            Some(route) => {
                ctx.route = Some(route);
                Ok(false)
            }
            None => {
                warn!("no route for host `{}`", ctx.host);
                session.respond_error(404).await?;
                Ok(true)
            }
        }
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Box<HttpPeer>> {
        let Some(route) = ctx.route.as_ref() else {
            return Err(Error::explain(
                ErrorType::InternalError,
                "upstream_peer called without a matched route",
            ));
        };
        let addr = route.addrs.get().await.map_err(|err| {
            Error::explain(
                ErrorType::ConnectError,
                format!("upstream resolution failed: {err:#}"),
            )
        })?;
        debug!(
            "{} -> {} ({})",
            ctx.host, route.upstream.address, route.pattern
        );
        Ok(Box::new(HttpPeer::new(
            addr,
            route.upstream.tls,
            route.upstream.sni.clone(),
        )))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let Some(route) = ctx.route.as_ref() else {
            return Ok(());
        };

        if !route.preserve_host {
            upstream_request.insert_header("Host", host_header(&route.upstream))?;
        }

        let client_ip = session
            .as_downstream()
            .client_addr()
            .map(|addr| addr.to_string());
        if let Some(ip) = &client_ip {
            let forwarded = match upstream_request
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
            {
                Some(existing) if !existing.is_empty() => format!("{existing}, {ip}"),
                _ => ip.clone(),
            };
            upstream_request.insert_header("X-Forwarded-For", forwarded)?;
            upstream_request.insert_header("X-Real-IP", ip.as_str())?;
        }
        upstream_request.insert_header("X-Forwarded-Proto", self.scheme)?;
        upstream_request.insert_header("X-Forwarded-Host", ctx.host.as_str())?;

        Ok(())
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        let status = session
            .as_downstream()
            .response_written()
            .map(|r| r.status.as_u16());
        match error {
            Some(err) => warn!(
                "{} {} -> {:?} error: {}",
                self.scheme, ctx.host, status, err
            ),
            None => debug!("{} {} -> {:?}", self.scheme, ctx.host, status),
        }
    }
}

fn host_header(upstream: &Upstream) -> String {
    let default_port = if upstream.tls { 443 } else { 80 };
    if upstream.port == default_port {
        upstream.host.clone()
    } else {
        format!("{}:{}", upstream.host, upstream.port)
    }
}

fn request_host(req: &RequestHeader) -> Option<String> {
    let raw = req
        .headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .or_else(|| req.uri.host())?;
    Some(normalize_host(raw))
}

/// Lowercase the host and strip the port (if any). IPv6 literals keep their
/// brackets.
pub fn normalize_host(raw: &str) -> String {
    let raw = raw.trim().trim_end_matches('.');
    let host = if let Some(rest) = raw.strip_prefix('[') {
        match rest.split_once(']') {
            Some((addr, _)) => format!("[{addr}]"),
            None => raw.to_string(),
        }
    } else if raw.matches(':').count() == 1 {
        match raw.rsplit_once(':') {
            Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host.to_string(),
            _ => raw.to_string(),
        }
    } else {
        raw.to_string()
    };
    host.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> RouteTable {
        let routes: Vec<RouteConfig> = serde_yaml::from_str(
            r#"
- domains: ["app.example.com"]
  upstream: "127.0.0.1:8080"
- domains: ["*.example.com"]
  upstream: "127.0.0.1:8081"
- domains: ["*"]
  upstream: "127.0.0.1:8082"
"#,
        )
        .unwrap();
        RouteTable::build(&routes).unwrap()
    }

    #[test]
    fn exact_beats_wildcard() {
        let table = table();
        let lookup = |host: &str| {
            table
                .match_normalized(&normalize_host(host))
                .unwrap()
                .upstream
                .address
                .clone()
        };
        assert_eq!(lookup("app.example.com:443"), "127.0.0.1:8080");
        assert_eq!(lookup("other.example.com"), "127.0.0.1:8081");
        assert_eq!(lookup("deep.other.example.com"), "127.0.0.1:8081");
        assert_eq!(lookup("unrelated.test"), "127.0.0.1:8082");
    }

    #[test]
    fn normalizes_hosts() {
        assert_eq!(normalize_host("Example.COM:8443"), "example.com");
        assert_eq!(normalize_host("example.com."), "example.com");
        assert_eq!(normalize_host("[::1]:8080"), "[::1]");
    }
}
