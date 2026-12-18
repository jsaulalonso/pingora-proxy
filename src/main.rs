mod acme;
mod config;
mod dns;
mod proxy;
mod tls;

use std::{env, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use log::{info, warn};
use pingora::{
    listeners::{ALPN, TlsAccept, tls::TlsSettings},
    proxy::http_proxy_service,
    server::Server,
};

use crate::{
    acme::{ensure_certificate, spawn_renewal},
    config::Config,
    proxy::{DomainProxy, ProxyMode, RouteTable},
    tls::{CertStore, DynamicCertResolver},
};

struct NoopTlsCallbacks;

#[async_trait]
impl TlsAccept for NoopTlsCallbacks {}

struct Args {
    config: PathBuf,
    once: bool,
}

fn parse_args() -> Result<Args> {
    let mut config = PathBuf::from("config.yaml");
    let mut once = false;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                config = args.next().context("--config requires a path")?.into();
            }
            "--once" => once = true,
            "-h" | "--help" => {
                println!(
                    "pingora-proxy {}\n\nUsage: pingora-proxy [-c|--config <file>] [--once]\n\n  -c, --config <file>  Configuration file (default: config.yaml)\n  --once              Issue/renew the certificate (if needed) and exit",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument `{other}` (try --help)"),
        }
    }
    Ok(Args { config, once })
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_secs()
        .init();

    let args = parse_args()?;
    let config = Config::load(&args.config)?;

    // rustls needs a process-wide crypto provider. Pingora's rustls backend
    // uses `ring`.
    pingora::tls::install_default_crypto_provider();

    let routes = Arc::new(RouteTable::build(&config.routes)?);
    let https_configured = config.listen.https.is_some();
    let base_domains = config.base_domains();

    let store = CertStore::new();
    if https_configured {
        let (cert_path, key_path) = config
            .cert_paths()
            .context("no certificate paths configured")?;
        if config.acme.enabled {
            ensure_certificate(&config.acme, &base_domains, &cert_path, &key_path, &store)?;
        } else {
            store.load_files(&cert_path, &key_path)?;
        }

        if args.once {
            info!("certificate is up to date, exiting (--once)");
            return Ok(());
        }
        if config.acme.enabled {
            spawn_renewal(
                config.acme.clone(),
                base_domains.clone(),
                cert_path,
                key_path,
                store.clone(),
            );
        }
    } else {
        if config.acme.enabled {
            warn!("ACME is enabled but there is no HTTPS listener; skipping certificates");
        }
        if args.once {
            bail!("--once requires an HTTPS listener and ACME (or TLS) configuration");
        }
    }

    let mut server = Server::new(None)?;
    server.bootstrap();

    if let Some(https_addr) = &config.listen.https {
        let resolver = Arc::new(DynamicCertResolver::new(store));
        let mut tls_settings = TlsSettings::with_callbacks(Box::new(NoopTlsCallbacks))?;
        tls_settings.set_cert_resolver(resolver);
        // Advertise HTTP/1.1 only. Some clients do not support HTTP/2.
        tls_settings.set_alpn(ALPN::H1);

        let proxy = DomainProxy::new(routes.clone(), ProxyMode::Route, "https");
        let mut service = http_proxy_service(&server.configuration, proxy);
        service.add_tls_with_settings(https_addr, None, tls_settings);
        server.add_service(service);
    }

    if let Some(http_addr) = &config.listen.http {
        let mode = if https_configured && config.redirect_http_to_https {
            ProxyMode::RedirectToHttps
        } else {
            ProxyMode::Route
        };
        let proxy = DomainProxy::new(routes, mode, "http");
        let mut service = http_proxy_service(&server.configuration, proxy);
        service.add_tcp(http_addr);
        server.add_service(service);
    }

    info!("starting pingora-proxy");
    server.run_forever();
}
