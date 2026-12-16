//! Signed ax release metadata, artifact downloads and availability checks.

pub(crate) mod cache;
pub(crate) mod net;
pub(crate) mod release;

#[cfg(unix)]
use std::time::Duration;

pub(crate) const CURRENT: &str = crate::VERSION;
pub(crate) const BASE: &str = "https://downloads.getaster.now/ax/preview";
const PUBLIC_KEY: &str = include_str!("../../../../release/ax-release.pub");
pub(crate) async fn latest(base: &str) -> anyhow::Result<release::Release> {
    let target = release::host_target()?;
    let client = net::client()?;
    let latest = net::metadata(&client, &format!("{base}/latest.json")).await?;
    let latest: release::Latest = serde_json::from_slice(&latest)?;
    release::Version::parse(&latest.version)?;
    net::release_metadata(&client, base, &latest.version)
        .await?
        .verify(PUBLIC_KEY, &latest.version, target)
}

/// Polled alongside the daemon's existing lifecycle and dropped on shutdown.
#[cfg(unix)]
pub(crate) async fn watch() {
    if cfg!(debug_assertions) || std::env::var_os("AX_UPDATE_CHECK").is_some_and(|v| v == "0") {
        std::future::pending::<()>().await;
    }
    let mut announced = None;
    loop {
        match latest(BASE).await {
            Ok(release) => {
                if release::Version::parse(&release.version).ok()
                    > release::Version::parse(CURRENT).ok()
                    && announced.as_ref() != Some(&release.version)
                {
                    tracing::info!(target: "ax::update", version = %release.version,
                        "A signed ax update is available; run ax update, or redeploy SSH-managed hosts");
                    announced = Some(release.version);
                }
            }
            Err(error) => tracing::debug!(target: "ax::update", %error, "Update check unavailable"),
        }
        tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
    }
}
