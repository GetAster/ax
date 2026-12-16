use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, ensure};
use tokio::io::AsyncWriteExt;

pub(crate) const MAX_METADATA: usize = 1024 * 1024;
pub(crate) const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;

pub(super) fn client_builder() -> anyhow::Result<reqwest::ClientBuilder> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(5))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .user_agent(format!("ax/{}", crate::VERSION)))
}

pub(crate) fn client() -> anyhow::Result<reqwest::Client> {
    Ok(client_builder()?.build()?)
}

pub(crate) async fn metadata(client: &reqwest::Client, url: &str) -> anyhow::Result<Vec<u8>> {
    let mut response = client.get(url).send().await?.error_for_status()?;
    ensure!(
        response
            .content_length()
            .is_none_or(|n| n <= MAX_METADATA as u64),
        "Update metadata exceeds its size limit"
    );
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= MAX_METADATA - data.len(),
            "Update metadata exceeds its size limit"
        );
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

pub(crate) async fn download(
    client: &reqwest::Client,
    url: &str,
    path: &Path,
    size: u64,
) -> anyhow::Result<()> {
    ensure!(size <= MAX_ARCHIVE, "Update archive exceeds its size limit");
    let mut response = client
        .get(url)
        .timeout(Duration::from_secs(900))
        .send()
        .await?
        .error_for_status()?;
    ensure!(
        response.content_length().is_none_or(|n| n == size),
        "Update archive size differs from signed manifest"
    );
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .context("Create update staging file")?;
    let mut written = 0u64;
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() as u64 <= size - written,
            "Update archive exceeds its signed size"
        );
        file.write_all(&chunk).await?;
        written += chunk.len() as u64;
    }
    ensure!(written == size, "Update archive is incomplete");
    file.sync_all().await?;
    Ok(())
}

/// Fetch only one exact version; callers decide whether a latest lookup is appropriate.
pub(super) async fn release_metadata(
    client: &reqwest::Client,
    base: &str,
    version: &str,
) -> anyhow::Result<super::release::Metadata> {
    super::release::Version::parse(version)?;
    let sums_url = format!("{base}/{version}/SHA256SUMS");
    let signature_url = format!("{base}/{version}/SHA256SUMS.sig");
    let manifest_url = format!("{base}/{version}/manifest.json");
    let (sums, signature, manifest) = tokio::try_join!(
        metadata(client, &sums_url),
        metadata(client, &signature_url),
        metadata(client, &manifest_url)
    )?;
    Ok(super::release::Metadata {
        sums,
        signature,
        manifest,
    })
}
