//! Configuration file parsing and validation.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

const DEFAULT_ACME_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
const DEFAULT_CERT_DIR: &str = "./certs";
const DEFAULT_CERT_NAME: &str = "wildcard";

fn default_true() -> bool {
    true
}

fn default_acme_directory() -> String {
    DEFAULT_ACME_DIRECTORY.to_string()
}

fn default_cert_dir() -> PathBuf {
    PathBuf::from(DEFAULT_CERT_DIR)
}

fn default_renew_before_days() -> u64 {
    30
}

fn default_check_interval_hours() -> u64 {
    12
}

fn default_dns_propagation_timeout() -> u64 {
    120
}

/// Top level configuration.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: ListenConfig,

    /// Redirect plain HTTP requests to HTTPS. Only used when an HTTPS
    /// listener is configured. Defaults to true.
    #[serde(default = "default_true")]
    pub redirect_http_to_https: bool,

    /// Certificate files used when ACME is disabled (or as an override of
    /// where ACME stores its certificate).
    #[serde(default)]
    pub tls: TlsConfig,

    #[serde(default)]
    pub acme: AcmeConfig,

    pub routes: Vec<RouteConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    /// Plain HTTP listener, e.g. `0.0.0.0:80`. Optional.
    #[serde(default)]
    pub http: Option<String>,
    /// HTTPS listener, e.g. `0.0.0.0:443`. Optional, but at least one of
    /// `http` / `https` must be set.
    #[serde(default)]
    pub https: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AcmeConfig {
    pub enabled: bool,
    /// Contact address registered with the ACME account.
    pub email: Option<String>,
    /// ACME directory URL. Use the Let's Encrypt staging URL while testing.
    pub directory_url: String,
    /// Where the account credentials, certificate and private key are stored.
    pub storage_dir: PathBuf,
    /// Renew when the certificate expires within this many days.
    pub renew_before_days: u64,
    /// How often the renewal thread checks the certificate.
    pub check_interval_hours: u64,
    /// How long to wait for the DNS-01 TXT record to propagate before
    /// continuing anyway (the ACME server retries validation on its own).
    pub dns_propagation_timeout_secs: u64,
    /// Base domains to request wildcard certificates for. When empty, they
    /// are derived from the configured routes.
    pub domains: Vec<String>,
    pub dns_provider: Option<DnsProviderConfig>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            email: None,
            directory_url: default_acme_directory(),
            storage_dir: default_cert_dir(),
            renew_before_days: default_renew_before_days(),
            check_interval_hours: default_check_interval_hours(),
            dns_propagation_timeout_secs: default_dns_propagation_timeout(),
            domains: Vec::new(),
            dns_provider: None,
        }
    }
}

/// DNS provider used for the ACME DNS-01 challenge.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum DnsProviderConfig {
    Cloudflare {
        /// API token (recommended). Supports `${ENV_VAR}` expansion.
        #[serde(default)]
        api_token: Option<String>,
        /// Global API key, used together with `email`.
        #[serde(default)]
        api_key: Option<String>,
        /// Email for global API key auth. Also supports `${ENV_VAR}`.
        #[serde(default)]
        email: Option<String>,
        /// Optional zone id. When omitted the zone is looked up by name.
        #[serde(default)]
        zone_id: Option<String>,
        /// Override the API base URL (mainly useful for tests).
        #[serde(default)]
        api_url: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Host names matched by this route. Supports exact names, wildcards
    /// (`*.example.com`, matching any depth of subdomains) and `*` as the
    /// catch-all route.
    pub domains: Vec<String>,
    /// Upstream authority: `host:port`, `http://host:port` or
    /// `https://host:port`.
    pub upstream: String,
    /// Upstream TLS SNI. Defaults to the upstream host when TLS is used.
    #[serde(default)]
    pub sni: Option<String>,
    /// Keep the original `Host` header when forwarding. Defaults to true.
    #[serde(default = "default_true")]
    pub preserve_host: bool,
}

/// A parsed upstream target.
#[derive(Debug, Clone)]
pub struct Upstream {
    /// `host:port` passed to Pingora.
    pub address: String,
    /// Host part, used for the `Host` header and default SNI.
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub sni: String,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut config: Config = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse config file {}", path.display()))?;
        config.expand_env()?;
        config.validate()?;
        Ok(config)
    }

    /// Expand `${VAR}` references in secret-bearing fields.
    fn expand_env(&mut self) -> Result<()> {
        if let Some(email) = self.acme.email.as_mut() {
            *email = expand_env(email)?;
        }
        if let Some(provider) = self.acme.dns_provider.as_mut() {
            match provider {
                DnsProviderConfig::Cloudflare {
                    api_token,
                    api_key,
                    email,
                    zone_id,
                    ..
                } => {
                    expand_opt(api_token)?;
                    expand_opt(api_key)?;
                    expand_opt(email)?;
                    expand_opt(zone_id)?;
                }
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        if self.listen.http.is_none() && self.listen.https.is_none() {
            bail!("`listen` must define at least one of `http` or `https`");
        }
        for (name, addr) in [
            ("listen.http", self.listen.http.as_deref()),
            ("listen.https", self.listen.https.as_deref()),
        ] {
            if let Some(addr) = addr {
                validate_listen_addr(addr)
                    .with_context(|| format!("invalid `{name}` address `{addr}`"))?;
            }
        }
        if self.routes.is_empty() {
            bail!("`routes` must contain at least one route");
        }

        // Validate every route eagerly so typos surface at startup.
        for (idx, route) in self.routes.iter().enumerate() {
            if route.domains.is_empty() {
                bail!("route #{idx} has an empty `domains` list");
            }
            for domain in &route.domains {
                validate_domain_pattern(domain)
                    .with_context(|| format!("route #{idx}: invalid domain pattern"))?;
            }
            parse_upstream(&route.upstream, route.sni.as_deref())
                .with_context(|| format!("route #{idx}: invalid upstream"))?;
        }

        if self.listen.https.is_some() {
            if self.acme.enabled {
                self.validate_acme()?;
            } else if self.tls.cert_file.is_none() || self.tls.key_file.is_none() {
                bail!(
                    "an HTTPS listener requires either `acme.enabled: true` or both \
                     `tls.cert_file` and `tls.key_file`"
                );
            }
        }
        Ok(())
    }

    fn validate_acme(&self) -> Result<()> {
        if self
            .acme
            .email
            .as_deref()
            .unwrap_or_default()
            .trim()
            .is_empty()
        {
            bail!("`acme.email` is required when ACME is enabled");
        }
        match &self.acme.dns_provider {
            Some(DnsProviderConfig::Cloudflare {
                api_token,
                api_key,
                email,
                ..
            }) => {
                if api_token.as_deref().unwrap_or_default().is_empty()
                    && (api_key.as_deref().unwrap_or_default().is_empty()
                        || email.as_deref().unwrap_or_default().is_empty())
                {
                    bail!("cloudflare DNS provider needs `api_token`, or `api_key` + `email`");
                }
            }
            None => bail!("`acme.dns_provider` is required when ACME is enabled"),
        }
        if self.acme.domains.is_empty() && self.base_domains().is_empty() {
            bail!("unable to derive any base domain for the ACME certificate");
        }
        Ok(())
    }

    /// Base domains (registrable domains) covered by the wildcard
    /// certificate. Explicit `acme.domains` win; otherwise they are derived
    /// from the route host names.
    pub fn base_domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let explicit: Vec<String> = self
            .acme
            .domains
            .iter()
            .map(|d| normalize_domain(d))
            .collect();
        if !explicit.is_empty() {
            for domain in explicit {
                if seen.insert(domain.clone()) {
                    out.push(domain);
                }
            }
            return out;
        }

        for route in &self.routes {
            for pattern in &route.domains {
                let host = pattern.trim_start_matches("*.").trim_start_matches('.');
                if host == "*" || host.is_empty() {
                    continue;
                }
                let base = psl::domain_str(host).unwrap_or(host).to_ascii_lowercase();
                if seen.insert(base.clone()) {
                    out.push(base);
                }
            }
        }
        out.sort();
        out
    }

    /// Certificate and key paths used by the HTTPS listener.
    pub fn cert_paths(&self) -> Option<(PathBuf, PathBuf)> {
        let cert = self.tls.cert_file.clone().unwrap_or_else(|| {
            self.acme
                .storage_dir
                .join(format!("{DEFAULT_CERT_NAME}.crt"))
        });
        let key = self.tls.key_file.clone().unwrap_or_else(|| {
            self.acme
                .storage_dir
                .join(format!("{DEFAULT_CERT_NAME}.key"))
        });
        Some((cert, key))
    }
}

fn expand_opt(value: &mut Option<String>) -> Result<()> {
    if let Some(v) = value.as_mut() {
        *v = expand_env(v)?;
    }
    Ok(())
}

/// Replace `${NAME}` with the value of the environment variable `NAME`.
pub fn expand_env(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find('}')
            .with_context(|| format!("unterminated environment variable in `{input}`"))?;
        let name = &after[..end];
        let value = std::env::var(name)
            .with_context(|| format!("environment variable `{name}` is not set"))?;
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn validate_listen_addr(addr: &str) -> Result<()> {
    let (_, port) = addr
        .rsplit_once(':')
        .with_context(|| "expected `host:port`")?;
    port.parse::<u16>()
        .with_context(|| format!("invalid port `{port}`"))?;
    Ok(())
}

fn normalize_domain(domain: &str) -> String {
    domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .trim_start_matches("*.")
        .to_string()
}

fn validate_domain_pattern(pattern: &str) -> Result<()> {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        bail!("empty domain pattern");
    }
    if pattern == "*" {
        return Ok(());
    }
    let rest = pattern.strip_prefix("*.").unwrap_or(pattern);
    if rest.contains('*') {
        bail!("`{pattern}`: `*` is only supported as the left-most label");
    }
    if rest.is_empty() || rest.starts_with('.') || rest.ends_with('.') {
        bail!("`{pattern}` is not a valid domain pattern");
    }
    if rest
        .split('.')
        .any(|label| label.is_empty() || label.contains(char::is_whitespace))
    {
        bail!("`{pattern}` is not a valid domain pattern");
    }
    Ok(())
}

/// Parse `host:port`, `http://host:port` or `https://host:port`.
pub fn parse_upstream(raw: &str, sni_override: Option<&str>) -> Result<Upstream> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("empty upstream");
    }
    let (scheme, authority) = match raw.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => ("http".to_string(), raw),
    };
    let tls = match scheme.as_str() {
        "http" => false,
        "https" => true,
        other => bail!("unsupported upstream scheme `{other}`"),
    };
    if authority.contains('/') {
        bail!("upstream must not contain a path: `{raw}`");
    }

    let (host, explicit_port) = split_host_port(authority)?;
    let port = explicit_port.unwrap_or(if tls { 443 } else { 80 });
    let host = host.to_ascii_lowercase();
    let address = if explicit_port.is_some() {
        authority.to_string()
    } else {
        format!("{host}:{port}")
    };
    let sni = match sni_override {
        Some(sni) => sni.to_string(),
        None if tls => host.clone(),
        None => String::new(),
    };
    Ok(Upstream {
        address,
        host,
        port,
        tls,
        sni,
    })
}

fn split_host_port(authority: &str) -> Result<(&str, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 literal: [::1]:8080
        let end = rest
            .find(']')
            .with_context(|| format!("unterminated IPv6 address in `{authority}`"))?;
        let host = &authority[..end + 2];
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Ok((host, None));
        }
        let port = tail
            .strip_prefix(':')
            .with_context(|| format!("invalid authority `{authority}`"))?;
        return Ok((host, Some(port.parse().context("invalid port")?)));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            Ok((host, Some(port.parse().context("invalid port")?)))
        }
        Some(_) => bail!("IPv6 addresses must be wrapped in brackets: `{authority}`"),
        None => Ok((authority, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstreams() {
        let u = parse_upstream("127.0.0.1:8080", None).unwrap();
        assert_eq!(u.address, "127.0.0.1:8080");
        assert!(!u.tls);

        let u = parse_upstream("https://backend.internal", None).unwrap();
        assert_eq!(u.address, "backend.internal:443");
        assert!(u.tls);
        assert_eq!(u.sni, "backend.internal");
    }

    #[test]
    fn example_config_parses() {
        let raw = include_str!("../config.example.yaml")
            .replace("${CLOUDFLARE_API_TOKEN}", "dummy-token");
        let mut config: Config = serde_yaml::from_str(&raw).unwrap();
        config.expand_env().unwrap();
        config.validate().unwrap();
        assert!(config.acme.enabled);
        assert_eq!(
            config.base_domains(),
            vec!["example.com".to_string(), "example.org".to_string()]
        );
    }

    #[test]
    fn derives_base_domains() {
        let yaml = r#"
listen:
  https: "0.0.0.0:443"
acme:
  enabled: true
  email: a@b.c
  dns_provider:
    type: cloudflare
    api_token: token
routes:
  - domains: ["app.example.com", "*.example.com"]
    upstream: "127.0.0.1:8080"
  - domains: ["foo.example.co.uk"]
    upstream: "127.0.0.1:8081"
"#;
        let config: Config = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(
            config.base_domains(),
            vec!["example.co.uk".to_string(), "example.com".to_string()]
        );
    }
}
