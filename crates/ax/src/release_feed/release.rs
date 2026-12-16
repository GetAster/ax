use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, bail, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::net::{MAX_ARCHIVE, MAX_METADATA};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Version(pub [u64; 3]);

impl Version {
    pub(crate) fn parse(value: &str) -> anyhow::Result<Self> {
        let parts = value.split('.').collect::<Vec<_>>();
        ensure!(
            parts.len() == 3,
            "Release version must be MAJOR.MINOR.PATCH"
        );
        let mut parsed = [0; 3];
        for (index, part) in parts.iter().enumerate() {
            ensure!(
                !part.is_empty()
                    && (part.len() == 1 || !part.starts_with('0'))
                    && part.bytes().all(|c| c.is_ascii_digit()),
                "Release version must be MAJOR.MINOR.PATCH"
            );
            parsed[index] = part.parse()?;
        }
        Ok(Self(parsed))
    }
}

#[derive(Deserialize)]
pub(crate) struct Latest {
    pub version: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Artifact {
    pub target: String,
    pub file: String,
    pub sha256: String,
    pub size: u64,
    pub binary_sha256: String,
    pub minimum_glibc: Option<String>,
    pub minimum_macos: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
    product: String,
    channel: String,
    version: String,
    artifacts: Vec<Artifact>,
}

#[derive(Clone, Debug)]
pub(crate) struct Release {
    pub version: String,
    pub artifact: Artifact,
}

fn filename(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && name.as_bytes()[0].is_ascii_alphanumeric()
}

fn checksum(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub(crate) fn hash(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub(crate) fn file_hash(path: &Path) -> anyhow::Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(hex::encode(hash.finalize()))
}

pub(crate) fn verify(
    sums: &[u8],
    signature: &[u8],
    manifest: &[u8],
    public_key: &str,
    expected_version: &str,
    target: &str,
) -> anyhow::Result<Release> {
    ensure!(
        [sums, signature, manifest]
            .iter()
            .all(|v| v.len() <= MAX_METADATA),
        "Update metadata exceeds its size limit"
    );
    let key =
        minisign_verify::PublicKey::decode(public_key).context("Invalid embedded release key")?;
    let signature = minisign_verify::Signature::decode(std::str::from_utf8(signature)?)?;
    key.verify(sums, &signature, false)
        .context("Release signature does not verify")?;
    let mut entries = BTreeMap::new();
    for line in std::str::from_utf8(sums)?.lines() {
        let (digest, name) = line
            .split_once("  ")
            .context("Invalid signed checksum list")?;
        ensure!(
            filename(name) && checksum(digest) && entries.insert(name, digest).is_none(),
            "Invalid signed checksum list"
        );
    }
    ensure!(
        entries.get("manifest.json").copied() == Some(hash(manifest).as_str()),
        "Release manifest checksum mismatch"
    );
    let manifest: Manifest = serde_json::from_slice(manifest)?;
    Version::parse(&manifest.version)?;
    ensure!(
        manifest.product == "ax"
            && manifest.channel == "preview"
            && manifest.version == expected_version,
        "Release product, channel or version mismatch"
    );
    let mut matches = manifest
        .artifacts
        .into_iter()
        .filter(|artifact| artifact.target == target);
    let artifact = matches
        .next()
        .context("Release has no artifact for this platform")?;
    ensure!(
        matches.next().is_none(),
        "Release has ambiguous platform artifacts"
    );
    ensure!(
        filename(&artifact.file) && checksum(&artifact.sha256) && checksum(&artifact.binary_sha256),
        "Invalid release artifact metadata"
    );
    ensure!(
        artifact.size > 0 && artifact.size <= MAX_ARCHIVE,
        "Update archive exceeds its size limit"
    );
    for minimum in [&artifact.minimum_glibc, &artifact.minimum_macos]
        .into_iter()
        .flatten()
    {
        platform_version(minimum)?;
    }
    ensure!(
        entries.get(artifact.file.as_str()).copied() == Some(artifact.sha256.as_str()),
        "Archive is not bound to signed checksums"
    );
    Ok(Release {
        version: manifest.version,
        artifact,
    })
}

pub(crate) fn target(os: &str, arch: &str, abi: &str) -> anyhow::Result<&'static str> {
    match (os, arch, abi) {
        ("macos", "aarch64", "native") => Ok("aarch64-apple-darwin"),
        ("linux", "x86_64", "gnu") => Ok("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64", "gnu") => Ok("aarch64-unknown-linux-gnu"),
        _ => bail!(
            "Signed ax releases are not published for this OS, architecture and ABI; supply --bundle <MANIFEST>"
        ),
    }
}

pub(crate) fn host_target() -> anyhow::Result<&'static str> {
    let abi = if cfg!(target_os = "linux") {
        if cfg!(target_env = "gnu") {
            "gnu"
        } else {
            "musl-static"
        }
    } else {
        "native"
    };
    target(std::env::consts::OS, std::env::consts::ARCH, abi)
}

/// Keep the signed bytes so cache hits can repeat every trust check offline.
pub(super) struct Metadata {
    pub sums: Vec<u8>,
    pub signature: Vec<u8>,
    pub manifest: Vec<u8>,
}

impl Metadata {
    pub(crate) fn verify(&self, key: &str, version: &str, target: &str) -> anyhow::Result<Release> {
        verify(
            &self.sums,
            &self.signature,
            &self.manifest,
            key,
            version,
            target,
        )
    }

    pub(crate) fn read(directory: &Path) -> anyhow::Result<Self> {
        let read = |name| {
            crate::files::read_bounded(&directory.join(name), MAX_METADATA, false)
                .map_err(|error| anyhow::anyhow!("{}", error.message()))
        };
        Ok(Self {
            sums: read("SHA256SUMS")?,
            signature: read("SHA256SUMS.sig")?,
            manifest: read("manifest.json")?,
        })
    }

    pub(crate) fn write(&self, directory: &Path) -> anyhow::Result<()> {
        for (name, bytes) in [
            ("SHA256SUMS", &self.sums),
            ("SHA256SUMS.sig", &self.signature),
            ("manifest.json", &self.manifest),
        ] {
            fs::write(directory.join(name), bytes)?;
        }
        Ok(())
    }
}

impl Release {
    pub(crate) fn check_platform(&self) -> anyhow::Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(minimum) = &self.artifact.minimum_macos {
            let output = std::process::Command::new("/usr/bin/sw_vers")
                .arg("-productVersion")
                .output()?;
            ensure!(output.status.success(), "Cannot determine macOS version");
            let actual = std::str::from_utf8(&output.stdout)?.trim();
            ensure!(
                platform_version(actual)? >= platform_version(minimum)?,
                "This update requires macOS {minimum} or newer"
            );
        }
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        if let Some(minimum) = &self.artifact.minimum_glibc {
            // SAFETY: glibc documents gnu_get_libc_version as returning a
            // pointer to a static, NUL-terminated string valid for the
            // process lifetime, so reading it here cannot outlive it.
            let actual =
                unsafe { std::ffi::CStr::from_ptr(libc::gnu_get_libc_version()) }.to_str()?;
            ensure!(
                platform_version(actual)? >= platform_version(minimum)?,
                "This update requires glibc {minimum} or newer"
            );
        }
        #[cfg(all(target_os = "linux", not(target_env = "gnu")))]
        bail!("Published Linux updates require glibc");
        Ok(())
    }

    pub(crate) fn unpack(&self, archive: &Path, destination: &Path) -> anyhow::Result<()> {
        ensure!(
            fs::metadata(archive)?.len() == self.artifact.size
                && file_hash(archive)? == self.artifact.sha256,
            "Archive size or checksum mismatch"
        );
        fs::create_dir(destination)?;
        let reader = flate2::read::GzDecoder::new(File::open(archive)?);
        let mut tar = tar::Archive::new(reader);
        let expected = BTreeSet::from(["ax", "LICENSE", "NOTICE.md", "THIRD-PARTY-NOTICES.txt"]);
        let mut seen = BTreeSet::new();
        let mut total = 0u64;
        for entry in tar.entries()? {
            let mut entry = entry?;
            let name = std::str::from_utf8(entry.path_bytes().as_ref())?.to_string();
            ensure!(
                expected.contains(name.as_str())
                    && seen.insert(name.clone())
                    && entry.header().entry_type().is_file(),
                "Unexpected update archive member or file type"
            );
            total = total
                .checked_add(entry.size())
                .context("Archive size overflow")?;
            ensure!(
                total <= MAX_ARCHIVE,
                "Expanded update exceeds its size limit"
            );
            let mut options = fs::OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            let mode = if name == "ax" { 0o755 } else { 0o644 };
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(mode);
            }
            let mut output = options.open(destination.join(&name))?;
            std::io::copy(&mut entry, &mut output)?;
            output.flush()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                output.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            output.sync_all()?;
        }
        ensure!(
            seen.iter().map(String::as_str).collect::<BTreeSet<_>>() == expected,
            "Update archive is incomplete"
        );
        ensure!(
            file_hash(&destination.join("ax"))? == self.artifact.binary_sha256,
            "Extracted executable checksum mismatch"
        );
        Ok(())
    }
}

fn platform_version(value: &str) -> anyhow::Result<Vec<u64>> {
    let parts: Vec<u64> = value
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    ensure!(
        !parts.is_empty() && parts.len() <= 3,
        "Invalid platform version"
    );
    let mut parts = parts;
    parts.resize(3, 0);
    Ok(parts)
}
