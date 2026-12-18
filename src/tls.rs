//! Dynamic certificate storage shared between the ACME renewer and the TLS
//! listener.

use std::{fmt, path::Path, sync::Arc};

use anyhow::{Context, Result};
use arc_swap::ArcSwapOption;
use pingora::tls::{ClientHello, CryptoProvider, ResolvesServerCert, sign::CertifiedKey};

/// Holds the current certificate chain + private key. Cheap to clone, the
/// actual certificate lives behind an `ArcSwap`.
#[derive(Clone)]
pub struct CertStore {
    inner: Arc<ArcSwapOption<CertifiedKey>>,
}

impl Default for CertStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CertStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ArcSwapOption::empty()),
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.inner.load().is_some()
    }

    /// Load a PEM certificate chain and key from disk into the store.
    pub fn load_files(&self, cert_path: &Path, key_path: &Path) -> Result<()> {
        let provider =
            CryptoProvider::get_default().context("rustls crypto provider is not installed")?;
        let cert = cert_path
            .to_str()
            .with_context(|| format!("non UTF-8 certificate path {}", cert_path.display()))?;
        let key = key_path
            .to_str()
            .with_context(|| format!("non UTF-8 key path {}", key_path.display()))?;
        let (certs, key) =
            pingora::tls::load_certs_and_key_files(cert, key)?.with_context(|| {
                format!(
                    "no certificate or private key found in {} / {}",
                    cert_path.display(),
                    key_path.display()
                )
            })?;
        let certified = CertifiedKey::from_der(certs, key, provider.as_ref())
            .context("certificate and private key do not match or are invalid")?;
        self.inner.store(Some(Arc::new(certified)));
        Ok(())
    }
}

/// SNI certificate resolver backed by a [`CertStore`].
pub struct DynamicCertResolver {
    store: CertStore,
}

impl DynamicCertResolver {
    pub fn new(store: CertStore) -> Self {
        Self { store }
    }
}

impl fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicCertResolver")
            .field("loaded", &self.store.is_loaded())
            .finish()
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.store.inner.load_full()
    }
}
