use super::Probe;
use aster_cli_kit::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Artifact {
    pub os: String,
    pub arch: String,
    /// Linux: gnu or musl-static. Other platforms: native.
    pub abi: String,
    pub version: String,
    pub file: PathBuf,
    pub sha256: String,
    pub size: u64,
}

/// Keep a downloaded selection alive until the caller finishes transferring it.
#[derive(Debug)]
pub(super) struct Selected {
    artifact: Artifact,
    _download: Option<crate::release_feed::cache::Download>,
}

impl std::ops::Deref for Selected {
    type Target = Artifact;
    fn deref(&self) -> &Artifact {
        &self.artifact
    }
}

pub(super) async fn resolve(home: &Path, probe: &Probe, bundle: Option<&Path>) -> Result<Selected> {
    let own_platform = std::env::consts::OS == probe.os
        && std::env::consts::ARCH == probe.arch
        && (probe.os != "linux" || local_abi() == "musl-static" || probe.libc == "gnu");
    if bundle.is_some() || own_platform {
        return Ok(Selected {
            artifact: select(probe, bundle)?,
            _download: None,
        });
    }
    if cfg!(debug_assertions) {
        return Err(Error::usage(
            "Development builds require --bundle <MANIFEST> for cross-platform deployment; use a signed release for automatic downloads",
        ));
    }
    let abi = if probe.os == "linux" {
        probe.libc.as_str()
    } else {
        "native"
    };
    let target = crate::release_feed::release::target(&probe.os, &probe.arch, abi)?;
    let (source_hash, _) = hash(&std::env::current_exe()?)?;
    let download =
        crate::release_feed::cache::download(home, crate::VERSION, target, &source_hash).await?;
    let artifact = Artifact {
        os: probe.os.clone(),
        arch: probe.arch.clone(),
        abi: abi.into(),
        version: download.release.version.clone(),
        file: download.file(),
        sha256: download.release.artifact.binary_sha256.clone(),
        size: std::fs::metadata(download.file())?.len(),
    };
    check_binary(&artifact)?;
    Ok(Selected {
        artifact,
        _download: Some(download),
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Bundle {
    pub format: u32,
    pub artifacts: Vec<Artifact>,
}

pub(super) fn hash(path: &Path) -> Result<(String, u64)> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let size = std::io::copy(&mut file, &mut hash)?;
    Ok((hex::encode(hash.finalize()), size))
}

fn local_abi() -> &'static str {
    if cfg!(target_os = "linux") {
        if cfg!(target_env = "musl") {
            "musl-static"
        } else {
            "gnu"
        }
    } else {
        "native"
    }
}

fn compatible(a: &Artifact, probe: &Probe) -> bool {
    a.os == probe.os
        && a.arch == probe.arch
        && match a.os.as_str() {
            "linux" => a.abi == "musl-static" || (a.abi == "gnu" && probe.libc == "gnu"),
            "macos" | "windows" => a.abi == "native",
            _ => false,
        }
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
}

// Reject wrong-platform files before transferring. The staged --version check
// also checks loader/CRT/glibc compatibility before activating an installation.
fn check_binary(a: &Artifact) -> Result<()> {
    let mut file = std::fs::File::open(&a.file)?;
    let mut header = [0u8; 64];
    file.read_exact(&mut header)
        .map_err(|_| Error::usage("artifact is too short to be a native ax executable"))?;
    let arch = match a.os.as_str() {
        "linux" if &header[..4] == b"\x7fELF" && header[4] == 2 && header[5] == 1 => {
            if a.abi == "musl-static" {
                let phoff = u64::from_le_bytes(header[32..40].try_into().unwrap());
                let step = u16::from_le_bytes(header[54..56].try_into().unwrap()) as u64;
                let count = u16::from_le_bytes(header[56..58].try_into().unwrap()) as u64;
                if count > 256
                    || (count > 0 && step < 56)
                    || phoff.saturating_add(step.saturating_mul(count)) > 1024 * 1024
                {
                    return Err(Error::usage("invalid ELF program-header table"));
                }
                for index in 0..count {
                    file.seek(SeekFrom::Start(phoff + index * step))?;
                    let mut kind = [0; 4];
                    file.read_exact(&mut kind)?;
                    if u32::from_le_bytes(kind) == 3 {
                        return Err(Error::usage(
                            "musl-static artifact declares a dynamic ELF interpreter",
                        ));
                    }
                }
            }
            match u16::from_le_bytes([header[18], header[19]]) {
                62 => "x86_64",
                183 => "aarch64",
                _ => "unsupported",
            }
        }
        "windows" if &header[..2] == b"MZ" => {
            let offset = u32::from_le_bytes(header[60..64].try_into().unwrap()) as u64;
            if offset > 1024 * 1024 {
                return Err(Error::usage("invalid PE header offset"));
            }
            file.seek(SeekFrom::Start(offset))?;
            let mut pe = [0; 6];
            file.read_exact(&mut pe)?;
            if &pe[..4] != b"PE\0\0" {
                return Err(Error::usage("invalid PE executable"));
            }
            match u16::from_le_bytes([pe[4], pe[5]]) {
                0x8664 => "x86_64",
                0xaa64 => "aarch64",
                _ => "unsupported",
            }
        }
        "macos" if &header[..4] == b"\xcf\xfa\xed\xfe" => {
            match u32::from_le_bytes(header[4..8].try_into().unwrap()) {
                0x01000007 => "x86_64",
                0x0100000c => "aarch64",
                _ => "unsupported",
            }
        }
        // Universal Mach-O bundles must be split into native artifacts for now.
        _ => {
            return Err(Error::usage(
                "artifact is not a supported native executable for the declared OS",
            ));
        }
    };
    if arch != a.arch {
        return Err(Error::usage(
            "artifact CPU architecture does not match its manifest",
        ));
    }
    Ok(())
}

pub(super) fn select(probe: &Probe, bundle: Option<&Path>) -> Result<Artifact> {
    let mut artifact = if let Some(manifest) = bundle {
        let metadata = std::fs::metadata(manifest)?;
        if metadata.len() > 1024 * 1024 {
            return Err(Error::usage("bundle manifest exceeds 1 MiB"));
        }
        let bundle: Bundle = serde_json::from_slice(&std::fs::read(manifest)?)?;
        if bundle.format != 1 {
            return Err(Error::usage("unsupported deployment bundle format"));
        }
        let mut matching = bundle
            .artifacts
            .into_iter()
            .filter(|a| compatible(a, probe));
        let mut selected = matching
            .next()
            .ok_or_else(|| Error::usage("bundle has no compatible artifact for this host"))?;
        if matching.next().is_some() {
            return Err(Error::usage(
                "bundle has multiple compatible artifacts; supply an unambiguous manifest",
            ));
        }
        if selected.file.is_absolute() {
            return Err(Error::usage("bundle artifact paths must be relative"));
        }
        let root = manifest.parent().unwrap_or(Path::new(".")).canonicalize()?;
        selected.file = root.join(&selected.file).canonicalize()?;
        if !selected.file.starts_with(&root) {
            return Err(Error::usage("artifact path escapes the bundle directory"));
        }
        selected
    } else {
        let a = Artifact {
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            abi: local_abi().into(),
            version: crate::VERSION.into(),
            file: std::env::current_exe()?.canonicalize()?,
            sha256: String::new(),
            size: 0,
        };
        if !compatible(&a, probe) {
            return Err(Error::usage(
                "this ax executable does not match the remote platform; supply --bundle <MANIFEST> built for that host",
            ));
        }
        a
    };
    if !valid_version(&artifact.version) {
        return Err(Error::usage("invalid artifact version"));
    }
    let (digest, size) = hash(&artifact.file)?;
    if bundle.is_some() && (artifact.sha256 != digest || artifact.size != size) {
        return Err(Error::usage(
            "local artifact checksum or size does not match the trusted bundle manifest",
        ));
    }
    artifact.sha256 = digest;
    artifact.size = size;
    check_binary(&artifact)?;
    Ok(artifact)
}

pub(super) fn pack(out: &Path) -> Result<PathBuf> {
    // Create a new bundle only; never overwrite artifacts being used by another deployment.
    std::fs::create_dir(out)?;
    let file = if cfg!(windows) { "ax.exe" } else { "ax" };
    let path = out.join(file);
    std::fs::copy(std::env::current_exe()?, &path)?;
    let (sha256, size) = hash(&path)?;
    let a = Artifact {
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        abi: local_abi().into(),
        version: crate::VERSION.into(),
        file: file.into(),
        sha256,
        size,
    };
    let manifest = out.join("manifest.json");
    std::fs::write(
        &manifest,
        serde_json::to_vec_pretty(&Bundle {
            format: 1,
            artifacts: vec![a],
        })?,
    )?;
    Ok(manifest)
}
