//! ACME certificate issuance and renewal using the DNS-01 challenge.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use log::{info, warn};
use rcgen::{CertificateParams, KeyPair};

use crate::{
    config::{AcmeConfig, DnsProviderConfig},
    dns::{CloudflareDns, DnsRecord, wait_for_txt_records},
    tls::CertStore,
};

/// How long to wait for the ACME order / certificate before giving up.
const ORDER_TIMEOUT: Duration = Duration::from_secs(300);

/// How many times a failed order is retried (with fresh TXT records).
const ISSUE_ATTEMPTS: usize = 3;

pub struct IssuedCertificate {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Issue a wildcard certificate (plus the apex domain) for every base domain.
/// All domains are grouped in a single order/certificate.
pub async fn issue_certificate(
    acme: &AcmeConfig,
    base_domains: &[String],
) -> Result<IssuedCertificate> {
    if base_domains.is_empty() {
        bail!("no base domains to request a certificate for");
    }
    let provider = acme
        .dns_provider
        .as_ref()
        .context("missing DNS provider configuration")?;
    let DnsProviderConfig::Cloudflare { .. } = provider;
    let dns = CloudflareDns::from_config(provider)?;
    let http = reqwest::Client::builder()
        .user_agent(concat!("pingora-proxy/", env!("CARGO_PKG_VERSION")))
        .build()?;

    let account = load_or_create_account(acme).await?;

    let identifiers: Vec<Identifier> = base_domains
        .iter()
        .flat_map(|base| {
            [
                Identifier::Dns(format!("*.{base}")),
                Identifier::Dns(base.clone()),
            ]
        })
        .collect();
    info!("requesting certificate for {identifiers:?}");

    let mut last_error = None;
    for attempt in 1..=ISSUE_ATTEMPTS {
        info!("ACME order attempt {attempt}/{ISSUE_ATTEMPTS}");
        let mut records: Vec<DnsRecord> = Vec::new();
        let result = async {
            let mut order = account
                .new_order(&NewOrder::new(&identifiers))
                .await
                .context("creating ACME order")?;
            complete_order(&mut order, base_domains, &dns, &http, acme, &mut records).await
        }
        .await;

        for record in &records {
            if let Err(err) = dns.delete_txt(record).await {
                warn!("failed to clean up TXT record {}: {err:#}", record.name);
            }
        }

        match result {
            Ok(certificate) => return Ok(certificate),
            Err(err) => {
                warn!("ACME attempt {attempt} failed: {err:#}");
                last_error = Some(err);
                if attempt < ISSUE_ATTEMPTS {
                    let delay = Duration::from_secs(10 * attempt as u64);
                    info!("retrying in {delay:?}");
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    Err(last_error.expect("at least one ACME attempt was made"))
}

async fn complete_order(
    order: &mut instant_acme::Order,
    base_domains: &[String],
    dns: &CloudflareDns,
    http: &reqwest::Client,
    acme: &AcmeConfig,
    records: &mut Vec<DnsRecord>,
) -> Result<IssuedCertificate> {
    // Phase 1: provision every TXT record. Wildcard and apex authorizations
    // share the same `_acme-challenge` name, so all values must coexist
    // before any challenge is marked ready.
    let mut pending: Vec<(String, String)> = Vec::new();
    {
        let mut auths = order.authorizations();
        while let Some(auth) = auths.next().await {
            let mut auth = auth.context("fetching ACME authorization")?;
            let challenge = auth
                .challenge(ChallengeType::Dns01)
                .context("ACME server did not offer a DNS-01 challenge")?;

            let identifier = challenge.identifier().to_string();
            let host = identifier.trim_start_matches("*.");
            let record_name = format!("_acme-challenge.{host}");
            let record_value = challenge.key_authorization().dns_value();

            info!("provisioning DNS-01 TXT record {record_name}");
            let record = dns
                .create_txt(&record_name, &record_value)
                .await
                .with_context(|| format!("creating TXT record {record_name}"))?;
            records.push(record);
            pending.push((record_name, record_value));
        }
    }

    wait_for_txt_records(
        http,
        &pending,
        Duration::from_secs(acme.dns_propagation_timeout_secs),
    )
    .await?;

    // Phase 2: all records exist, mark every challenge ready.
    {
        let mut auths = order.authorizations();
        while let Some(auth) = auths.next().await {
            let mut auth = auth.context("fetching ACME authorization")?;
            let mut challenge = auth
                .challenge(ChallengeType::Dns01)
                .context("ACME server did not offer a DNS-01 challenge")?;
            let identifier = challenge.identifier().to_string();
            challenge
                .set_ready()
                .await
                .with_context(|| format!("marking challenge for {identifier} ready"))?;
            info!("challenge for {identifier} marked ready");
        }
    }

    let retry = RetryPolicy::default().timeout(ORDER_TIMEOUT);
    let status = order
        .poll_ready(&retry)
        .await
        .context("waiting for ACME order to become ready")?;
    if status != OrderStatus::Ready {
        bail!("ACME order became {status:?} instead of ready");
    }

    let (csr_der, key_pem) = build_csr(base_domains)?;
    order
        .finalize_csr(&csr_der)
        .await
        .context("finalizing ACME order")?;

    let cert_pem = order
        .poll_certificate(&retry)
        .await
        .context("waiting for the certificate to be issued")?;
    Ok(IssuedCertificate { cert_pem, key_pem })
}

/// Build the CSR for the order. The SANs must be exactly the identifiers of
/// the order; the ACME server rejects a CSR that asks for anything else.
fn build_csr(base_domains: &[String]) -> Result<(Vec<u8>, String)> {
    let key_pair = KeyPair::generate().context("generating certificate key")?;
    let sans: Vec<String> = base_domains
        .iter()
        .flat_map(|base| [format!("*.{base}"), base.clone()])
        .collect();
    let mut params = CertificateParams::new(sans).context("building CSR parameters")?;
    // rcgen defaults to CN "rcgen self signed cert", which ACME CAs reject as
    // an invalid domain name. The SANs are all the CA needs.
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params
        .serialize_request(&key_pair)
        .context("building CSR")?;
    Ok((csr.der().to_vec(), key_pair.serialize_pem()))
}

async fn load_or_create_account(acme: &AcmeConfig) -> Result<Account> {
    let credentials_path = acme.storage_dir.join("acme-account.json");
    let builder = Account::builder()?;
    if credentials_path.exists() {
        let raw = fs::read(&credentials_path)
            .with_context(|| format!("reading ACME account {}", credentials_path.display()))?;
        let credentials: AccountCredentials =
            serde_json::from_slice(&raw).context("parsing ACME account credentials")?;
        return builder
            .from_credentials(credentials)
            .await
            .context("restoring ACME account");
    }

    let email = acme.email.as_deref().context("missing acme.email")?;
    let contact = format!("mailto:{email}");
    let (account, credentials) = builder
        .create(
            &NewAccount {
                contact: &[contact.as_str()],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            acme.directory_url.clone(),
            None,
        )
        .await
        .context("creating ACME account")?;
    let raw = serde_json::to_vec_pretty(&credentials)?;
    write_file(&credentials_path, &raw, 0o600)?;
    Ok(account)
}

/// Number of days until the certificate in `path` expires, if it can be read.
pub fn days_until_expiry(path: &Path) -> Option<i64> {
    let raw = fs::read(path).ok()?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&raw).ok()?;
    let cert = pem.parse_x509().ok()?;
    let not_after = cert.validity().not_after.timestamp();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    Some((not_after - now) / 86_400)
}

/// Ensure a valid certificate exists, issuing/renewing it if needed. If
/// issuance fails but an existing certificate is still present it is used
/// anyway (with a warning), so a temporary ACME outage does not take the
/// proxy down.
pub fn ensure_certificate(
    acme: &AcmeConfig,
    base_domains: &[String],
    cert_path: &Path,
    key_path: &Path,
    store: &CertStore,
) -> Result<()> {
    let needs_renewal = match days_until_expiry(cert_path) {
        Some(days) => days < acme.renew_before_days as i64,
        None => true,
    };
    let have_existing = cert_path.exists() && key_path.exists();

    if !needs_renewal {
        match store.load_files(cert_path, key_path) {
            Ok(()) => {
                info!("certificate {} is still valid", cert_path.display());
                return Ok(());
            }
            Err(err) => {
                warn!("existing certificate could not be loaded ({err:#}); requesting a new one")
            }
        }
    }

    info!("certificate is missing or expiring, requesting a new one");
    match issue_and_store(acme, base_domains, cert_path, key_path, store) {
        Ok(()) => Ok(()),
        Err(err) if have_existing => {
            warn!("certificate renewal failed, keeping the existing certificate: {err:#}");
            store.load_files(cert_path, key_path)?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn issue_and_store(
    acme: &AcmeConfig,
    base_domains: &[String],
    cert_path: &Path,
    key_path: &Path,
    store: &CertStore,
) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("creating ACME runtime")?;
    let issued = runtime.block_on(issue_certificate(acme, base_domains))?;

    fs::create_dir_all(
        cert_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    write_file(cert_path, issued.cert_pem.as_bytes(), 0o644)?;
    write_file(key_path, issued.key_pem.as_bytes(), 0o600)?;
    store.load_files(cert_path, key_path)?;
    info!("certificate written to {}", cert_path.display());
    Ok(())
}

/// Spawn a background thread that periodically checks and renews the
/// certificate. The renewed certificate is hot-reloaded into the TLS listener.
pub fn spawn_renewal(
    acme: AcmeConfig,
    base_domains: Vec<String>,
    cert_path: PathBuf,
    key_path: PathBuf,
    store: CertStore,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("acme-renewal".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    warn!("could not start ACME renewal runtime: {err}");
                    return;
                }
            };
            loop {
                std::thread::sleep(Duration::from_secs(acme.check_interval_hours.max(1) * 3600));
                let needs_renewal = match days_until_expiry(&cert_path) {
                    Some(days) => days < acme.renew_before_days as i64 || !store.is_loaded(),
                    None => true,
                };
                if !needs_renewal {
                    continue;
                }
                info!("renewing certificate");
                let result = runtime.block_on(issue_certificate(&acme, &base_domains));
                match result {
                    Ok(issued) => {
                        if let Err(err) = write_file(&cert_path, issued.cert_pem.as_bytes(), 0o644)
                            .and_then(|_| write_file(&key_path, issued.key_pem.as_bytes(), 0o600))
                        {
                            warn!("failed to persist renewed certificate: {err:#}");
                            continue;
                        }
                        match store.load_files(&cert_path, &key_path) {
                            Ok(()) => info!("certificate renewed and reloaded"),
                            Err(err) => warn!("failed to reload certificate: {err:#}"),
                        }
                    }
                    Err(err) => warn!("certificate renewal failed: {err:#}"),
                }
            }
        })
        .expect("failed to spawn ACME renewal thread")
}

fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509CertificationRequest};

    #[test]
    fn csr_has_sans_and_no_common_name() {
        let domains = vec!["example.com".to_string(), "example.org".to_string()];
        let (der, key_pem) = build_csr(&domains).unwrap();
        assert!(key_pem.contains("PRIVATE KEY"));

        let (_, csr) = X509CertificationRequest::from_der(&der).unwrap();
        assert_eq!(
            csr.certification_request_info
                .subject
                .iter_common_name()
                .count(),
            0
        );

        let san = csr
            .requested_extensions()
            .unwrap()
            .find_map(|ext| match ext {
                ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .unwrap();
        let names: Vec<&str> = san
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::DNSName(name) => Some(*name),
                _ => None,
            })
            .collect();
        assert_eq!(
            names,
            vec![
                "*.example.com",
                "example.com",
                "*.example.org",
                "example.org"
            ]
        );
    }
}
