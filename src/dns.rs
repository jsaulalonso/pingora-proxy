//! Cloudflare DNS API client used for ACME DNS-01 challenges.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use log::{debug, warn};
use serde::Deserialize;

use crate::config::DnsProviderConfig;

const DEFAULT_API_URL: &str = "https://api.cloudflare.com/client/v4";

#[derive(Debug, Deserialize)]
struct ApiResponse<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
    result: Option<T>,
}

#[derive(Debug, Deserialize)]
struct ApiError {
    code: u64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct Zone {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct Record {
    id: String,
}

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub zone_id: String,
    pub id: String,
    pub name: String,
}

enum Auth {
    Token(String),
    GlobalKey { email: String, key: String },
}

pub struct CloudflareDns {
    client: reqwest::Client,
    auth: Auth,
    api_url: String,
    configured_zone: Option<String>,
    zone_cache: Mutex<HashMap<String, String>>,
}

impl CloudflareDns {
    pub fn from_config(config: &DnsProviderConfig) -> Result<Self> {
        let DnsProviderConfig::Cloudflare {
            api_token,
            api_key,
            email,
            zone_id,
            api_url,
        } = config;

        let auth = match (api_token, api_key, email) {
            (Some(token), _, _) if !token.is_empty() => Auth::Token(token.clone()),
            (_, Some(key), Some(email)) if !key.is_empty() && !email.is_empty() => {
                Auth::GlobalKey {
                    email: email.clone(),
                    key: key.clone(),
                }
            }
            _ => bail!("cloudflare provider needs `api_token`, or `api_key` + `email`"),
        };

        Ok(Self {
            client: reqwest::Client::builder()
                .user_agent(concat!("pingora-proxy/", env!("CARGO_PKG_VERSION")))
                .build()?,
            auth,
            api_url: api_url
                .clone()
                .unwrap_or_else(|| DEFAULT_API_URL.to_string()),
            configured_zone: zone_id.clone(),
            zone_cache: Mutex::new(HashMap::new()),
        })
    }

    fn request(&self, method: reqwest::Method, url: &str) -> reqwest::RequestBuilder {
        let builder = self.client.request(method, url);
        match &self.auth {
            Auth::Token(token) => builder.bearer_auth(token),
            Auth::GlobalKey { email, key } => builder
                .header("X-Auth-Email", email)
                .header("X-Auth-Key", key),
        }
    }

    async fn zone_for(&self, domain: &str) -> Result<String> {
        if let Some(zone) = &self.configured_zone {
            return Ok(zone.clone());
        }
        if let Some(zone) = self
            .zone_cache
            .lock()
            .expect("zone cache poisoned")
            .get(domain)
            .cloned()
        {
            return Ok(zone);
        }

        // Walk up the labels: _acme-challenge.sub.example.com -> sub.example.com -> example.com -> com
        let mut candidate = domain.trim_end_matches('.').to_string();
        loop {
            let url = format!("{}/zones", self.api_url);
            let response = self
                .request(reqwest::Method::GET, &url)
                .query(&[("name", candidate.as_str()), ("status", "active")])
                .send()
                .await
                .context("cloudflare: listing zones")?;
            let status = response.status();
            let body: ApiResponse<Vec<Zone>> = response
                .json()
                .await
                .context("cloudflare: parsing zone list")?;
            if !status.is_success() || !body.success {
                bail!(
                    "cloudflare zone lookup failed: {}",
                    format_errors(&body.errors)
                );
            }
            if let Some(zone) = body.result.and_then(|zones| zones.into_iter().next()) {
                debug!("cloudflare: domain {domain} belongs to zone {}", zone.name);
                self.zone_cache
                    .lock()
                    .expect("zone cache poisoned")
                    .insert(domain.to_string(), zone.id.clone());
                return Ok(zone.id);
            }
            match candidate.split_once('.') {
                Some((_, parent)) if parent.contains('.') => candidate = parent.to_string(),
                _ => bail!("cloudflare: no zone found for `{domain}`"),
            }
        }
    }

    /// Create the TXT record and return its handle.
    pub async fn create_txt(&self, name: &str, value: &str) -> Result<DnsRecord> {
        let zone_id = self
            .zone_for(name.trim_start_matches("_acme-challenge."))
            .await?;
        let url = format!("{}/zones/{zone_id}/dns_records", self.api_url);
        let response = self
            .request(reqwest::Method::POST, &url)
            .json(&serde_json::json!({
                "type": "TXT",
                "name": name,
                "content": value,
                "ttl": 60,
            }))
            .send()
            .await
            .context("cloudflare: creating TXT record")?;
        let status = response.status();
        let body: ApiResponse<Record> = response
            .json()
            .await
            .context("cloudflare: parsing TXT record response")?;
        if !status.is_success() || !body.success {
            bail!(
                "cloudflare failed to create TXT record {name}: {}",
                format_errors(&body.errors)
            );
        }
        let record = body
            .result
            .context("cloudflare: empty TXT record response")?;
        debug!("cloudflare: created TXT {name} (id {})", record.id);
        Ok(DnsRecord {
            zone_id,
            id: record.id,
            name: name.to_string(),
        })
    }

    pub async fn delete_txt(&self, record: &DnsRecord) -> Result<()> {
        let url = format!(
            "{}/zones/{}/dns_records/{}",
            self.api_url, record.zone_id, record.id
        );
        let response = self
            .request(reqwest::Method::DELETE, &url)
            .send()
            .await
            .context("cloudflare: deleting TXT record")?;
        let status = response.status();
        let body: ApiResponse<serde_json::Value> = response
            .json()
            .await
            .context("cloudflare: parsing delete response")?;
        if !status.is_success() || !body.success {
            bail!(
                "cloudflare failed to delete TXT record {}: {}",
                record.name,
                format_errors(&body.errors)
            );
        }
        debug!("cloudflare: deleted TXT {}", record.name);
        Ok(())
    }
}

fn format_errors(errors: &[ApiError]) -> String {
    if errors.is_empty() {
        return "unknown error".to_string();
    }
    errors
        .iter()
        .map(|e| format!("{} ({})", e.message, e.code))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Public DNS-over-HTTPS resolvers used to check propagation. Querying more
/// than one avoids being fooled by a cached negative answer in a single
/// resolver right after the TXT record is created.
const DOH_ENDPOINTS: [&str; 2] = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
];

/// Poll public DoH resolvers until every expected TXT value is visible.
/// Returns false on timeout (callers may decide to continue anyway).
pub async fn wait_for_txt_records(
    client: &reqwest::Client,
    expected: &[(String, String)],
    timeout: Duration,
) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    // Give the authoritative servers a moment to pick up the new records
    // before the first query (and before a negative answer can get cached).
    tokio::time::sleep(Duration::from_secs(2)).await;
    loop {
        let mut missing = Vec::new();
        for (name, value) in expected {
            let (visible, details) = txt_visible(client, name, value).await;
            if !visible {
                missing.push(format!("{name}={value}: {details}"));
            }
        }
        if missing.is_empty() {
            return Ok(true);
        }
        debug!("TXT records not propagated yet: {}", missing.join(" | "));
        if Instant::now() >= deadline {
            warn!(
                "timed out after {:?} waiting for TXT records to propagate; \
                 continuing, the ACME server will retry validation. Last result: {}",
                timeout,
                missing.join(" | ")
            );
            return Ok(false);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Check whether `value` is visible for `name` from at least one DoH resolver.
/// The second element describes what each resolver returned when not visible.
async fn txt_visible(client: &reqwest::Client, name: &str, value: &str) -> (bool, String) {
    let mut details = Vec::new();
    for endpoint in DOH_ENDPOINTS {
        match fetch_txt(client, endpoint, name).await {
            Ok(values) => {
                if values.iter().any(|v| v == value) {
                    return (true, String::new());
                }
                details.push(format!("{endpoint}: {values:?}"));
            }
            Err(err) => details.push(format!("{endpoint}: {err:#}")),
        }
    }
    (false, details.join("; "))
}

async fn fetch_txt(client: &reqwest::Client, endpoint: &str, name: &str) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct DohResponse {
        // DoH JSON uses the capitalized `Answer` field.
        #[serde(rename = "Answer", default)]
        answer: Vec<DohAnswer>,
    }
    #[derive(Deserialize)]
    struct DohAnswer {
        #[serde(default)]
        data: String,
    }

    let response = client
        .get(endpoint)
        .query(&[("name", name), ("type", "TXT")])
        .header("Accept", "application/dns-json")
        .send()
        .await?;
    if !response.status().is_success() {
        bail!("DoH query to {endpoint} returned {}", response.status());
    }
    let body: DohResponse = response.json().await?;
    Ok(body
        .answer
        .into_iter()
        .map(|a| a.data.trim_matches('"').to_string())
        .collect())
}
