//! Source-side deployment downloads. Selected files live outside the removable cache.
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};

use super::{BASE, PUBLIC_KEY, net, release};

pub(crate) const TARGETS: [&str; 3] = [
    "aarch64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
];

#[derive(Debug)]
pub(crate) struct Download {
    directory: tempfile::TempDir,
    pub release: release::Release,
}

impl Download {
    pub(crate) fn file(&self) -> PathBuf {
        self.directory.path().join("ax")
    }
}

fn directory(path: &Path) -> anyhow::Result<()> {
    ensure!(
        !fs::symlink_metadata(path)?.file_type().is_symlink() && path.is_dir(),
        "Deployment cache directory is not a real directory"
    );
    Ok(())
}

fn private_directory(path: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => directory(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::platform::private::private_dir(path)
                .map_err(|error| anyhow::anyhow!("{}", error.message()))?;
            directory(path)
        }
        Err(error) => Err(error.into()),
    }
}

fn cache_parent(home: &Path) -> anyhow::Result<PathBuf> {
    let parent = home.join("cache");
    private_directory(&parent)?;
    Ok(parent)
}

fn lock(parent: &Path) -> anyhow::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let lock = options.open(parent.join("deploy.lock"))?;
    ensure!(
        lock.metadata()?.is_file(),
        "Deployment cache lock is not a regular file"
    );
    fs2::FileExt::lock_exclusive(&lock)?;
    Ok(lock)
}

fn retain(source: &Path, destination: &Path) -> anyhow::Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    ensure!(
        metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() <= net::MAX_ARCHIVE,
        "Cached deployment binary is not a bounded regular file"
    );
    if fs::hard_link(source, destination).is_err() {
        fs::copy(source, destination)?;
    }
    Ok(())
}

fn verified(
    metadata: &release::Metadata,
    key: &str,
    version: &str,
    target: &str,
    source_target: &str,
    source_hash: &str,
) -> anyhow::Result<release::Release> {
    let release = metadata.verify(key, version, target)?;
    let source = metadata.verify(key, version, source_target)?;
    ensure!(
        source.artifact.binary_sha256 == source_hash,
        "This ax build is not the published {version} release; supply --bundle <MANIFEST> for cross-platform deployment"
    );
    Ok(release)
}

fn generation(parent: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    let path = parent.join("deploy-generation");
    if !path.try_exists()? {
        return Ok(None);
    }
    Ok(Some(
        crate::files::read_bounded(&path, 64, false)
            .map_err(|error| anyhow::anyhow!("{}", error.message()))?,
    ))
}

fn cached(
    parent: &Path,
    version: &str,
    target: &str,
    key: &str,
    source_target: &str,
    source_hash: &str,
) -> anyhow::Result<(Option<Download>, Option<Vec<u8>>)> {
    let _lock = lock(parent)?;
    let observed_generation = generation(parent)?;
    let root = parent.join("deploy");
    if !root.try_exists()? {
        return Ok((None, observed_generation));
    }
    directory(&root)?;
    let platform = root.join(target);
    if !platform.try_exists()? {
        return Ok((None, observed_generation));
    }
    directory(&platform)?;
    let entry = platform.join(version);
    if !entry.try_exists()? {
        return Ok((None, observed_generation));
    }
    directory(&entry)?;
    let metadata = release::Metadata::read(&entry)?;
    let release = verified(&metadata, key, version, target, source_target, source_hash)?;
    let directory = tempfile::Builder::new()
        .prefix("ax-deploy-selected-")
        .tempdir_in(parent)?;
    let selected = directory.path().join("ax");
    retain(&entry.join("ax"), &selected)?;
    ensure!(
        release::file_hash(&selected)? == release.artifact.binary_sha256,
        "Cached deployment binary checksum mismatch"
    );
    Ok((Some(Download { directory, release }), observed_generation))
}

pub(crate) async fn download(
    home: &Path,
    version: &str,
    target: &str,
    source_hash: &str,
) -> anyhow::Result<Download> {
    fetch(
        home,
        version,
        target,
        release::host_target()?,
        source_hash,
        Repository {
            base: BASE,
            key: PUBLIC_KEY,
            client: &net::client()?,
        },
    )
    .await
}

// Explicit repository parameters keep test fixtures isolated from the production trust root.
struct Repository<'a> {
    base: &'a str,
    key: &'a str,
    client: &'a reqwest::Client,
}

async fn fetch(
    home: &Path,
    version: &str,
    target: &str,
    source_target: &str,
    source_hash: &str,
    repository: Repository<'_>,
) -> anyhow::Result<Download> {
    let Repository { base, key, client } = repository;
    release::Version::parse(version)?;
    ensure!(
        TARGETS.contains(&target),
        "No signed deployment package for this platform; supply --bundle <MANIFEST>"
    );
    let parent = cache_parent(home)?;
    let (download, observed_generation) =
        cached(&parent, version, target, key, source_target, source_hash)?;
    if let Some(download) = download {
        return Ok(download);
    }
    let metadata = net::release_metadata(client, base, version).await
        .with_context(|| format!("Cannot obtain the signed ax {version} release; use --bundle <MANIFEST> for an unpublished build or offline deployment"))?;
    let release = verified(&metadata, key, version, target, source_target, source_hash)?;
    let staging = tempfile::Builder::new()
        .prefix("ax-deploy-download-")
        .tempdir_in(&parent)?;
    let archive = staging.path().join("release.tar.gz");
    net::download(
        client,
        &format!("{base}/{version}/{}", release.artifact.file),
        &archive,
        release.artifact.size,
    )
    .await?;
    let unpacked = staging.path().join("unpacked");
    let unpack_release = release.clone();
    let unpack_path = unpacked.clone();
    tokio::task::spawn_blocking(move || unpack_release.unpack(&archive, &unpack_path)).await??;
    let selected = tempfile::Builder::new()
        .prefix("ax-deploy-selected-")
        .tempdir_in(&parent)?;
    retain(&unpacked.join("ax"), &selected.path().join("ax"))?;
    let _lock = lock(&parent)?;
    if generation(&parent)? != observed_generation {
        // A self-update cleared this cache while the download was running.
        return Ok(Download {
            directory: selected,
            release,
        });
    }
    let root = parent.join("deploy");
    private_directory(&root)?;
    let platform = root.join(target);
    private_directory(&platform)?;
    let entry = platform.join(version);
    if !entry.try_exists()? {
        let publication = tempfile::Builder::new()
            .prefix(".publish-")
            .tempdir_in(&platform)?;
        metadata.write(publication.path())?;
        retain(&selected.path().join("ax"), &publication.path().join("ax"))?;
        fs::rename(publication.path(), &entry)?;
    }
    Ok(Download {
        directory: selected,
        release,
    })
}

/// Only downloader-owned platform directories are removed; retained selections are siblings.
pub(crate) fn clear_other_platforms(home: &Path, current_target: &str) -> anyhow::Result<()> {
    let parent = home.join("cache");
    if !parent.try_exists()? {
        return Ok(());
    }
    directory(&parent)?;
    let _lock = lock(&parent)?;
    let marker = tempfile::NamedTempFile::new_in(&parent)?;
    fs::write(marker.path(), uuid::Uuid::new_v4().to_string())?;
    marker.persist(parent.join("deploy-generation"))?;
    let root = parent.join("deploy");
    if !root.try_exists()? {
        return Ok(());
    }
    directory(&root)?;
    for target in TARGETS
        .into_iter()
        .filter(|target| *target != current_target)
    {
        let path = root.join(target);
        if path.try_exists()? {
            directory(&path)?;
            fs::remove_dir_all(path)?;
        }
    }
    Ok(())
}
