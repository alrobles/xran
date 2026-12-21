//! Atomic CAS tarball store, `index.json`, `windows_index.json`, and CRAN `PACKAGES[.gz]` generator.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

pub use crate::dcf::PackageProvenance;
use crate::dcf::{
    CranVersion, ParsedDescription, ensure_package_allowed,
    format_cran_packages_entry_with_provenance, to_cli_alias, validate_r_minor,
};

pub const MAX_PUBLISH_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ARCHIVE_ENTRIES: usize = 4_096;
pub const MAX_EXPANSION_RATIO: u64 = 100;
pub(crate) const EXPANSION_GRACE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryPackageVersion {
    pub name: String,
    pub cli_alias: String,
    pub version: String,
    pub title: String,
    pub license: String,
    pub needs_compilation: String,
    pub depends: Vec<String>,
    pub imports: Vec<String>,
    pub suggests: Vec<String>,
    pub linking_to: Vec<String>,
    pub tarball_sha256: String,
    pub tree_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub d_xr_sha256: Option<String>,
    pub tarball_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_path: Option<String>,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_payload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsBinaryVersion {
    pub r_minor: String,
    pub name: String,
    pub version: String,
    pub license: String,
    pub needs_compilation: String,
    pub depends: Vec<String>,
    pub imports: Vec<String>,
    pub suggests: Vec<String>,
    pub linking_to: Vec<String>,
    pub zip_sha256: String,
    pub zip_path: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_payload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryIndex {
    pub registry_version: u32,
    pub packages: BTreeMap<String, Vec<RegistryPackageVersion>>,
}

impl Default for RegistryIndex {
    fn default() -> Self {
        Self {
            registry_version: 1,
            packages: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsBinaryIndex {
    pub by_r_minor: BTreeMap<String, BTreeMap<String, Vec<WindowsBinaryVersion>>>,
}

pub struct RegistryStore {
    pub data_dir: PathBuf,
    pub index: RwLock<RegistryIndex>,
    pub windows_index: RwLock<WindowsBinaryIndex>,
    pub submissions_lock: Mutex<()>,
    pub allow_uncompiled_s2: bool,
}

impl RegistryStore {
    pub fn open(data_dir: &Path) -> anyhow::Result<Self> {
        let cas_dir = data_dir.join("cas");
        let stubs_dir = data_dir.join("stubs");
        let contrib_dir = data_dir.join("src").join("contrib");
        let submissions_dir = data_dir.join("submissions");
        let quarantine_dir = data_dir.join("quarantine");

        fs::create_dir_all(&cas_dir)?;
        fs::create_dir_all(&stubs_dir)?;
        fs::create_dir_all(&contrib_dir)?;
        fs::create_dir_all(&submissions_dir)?;
        fs::create_dir_all(&quarantine_dir)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode_700 = fs::Permissions::from_mode(0o700);
            fs::set_permissions(&cas_dir, mode_700.clone())?;
            fs::set_permissions(&submissions_dir, mode_700.clone())?;
            fs::set_permissions(&quarantine_dir, mode_700)?;
        }

        let index_path = data_dir.join("index.json");
        let index = if index_path.is_file() {
            let raw = fs::read_to_string(&index_path)?;
            serde_json::from_str(&raw).context("failed to parse existing index.json")?
        } else {
            RegistryIndex::default()
        };

        let win_index_path = data_dir.join("windows_index.json");
        let windows_index = if win_index_path.is_file() {
            let raw = fs::read_to_string(&win_index_path)?;
            serde_json::from_str(&raw).context("failed to parse existing windows_index.json")?
        } else {
            WindowsBinaryIndex::default()
        };

        let needs_init = !index_path.is_file();
        let store = Self {
            data_dir: data_dir.to_path_buf(),
            index: RwLock::new(index),
            windows_index: RwLock::new(windows_index),
            submissions_lock: Mutex::new(()),
            allow_uncompiled_s2: false,
        };
        if needs_init {
            let guard = store
                .index
                .try_read()
                .context("unexpected lock contention during init")?;
            store.write_index_and_packages(&guard)?;
        }
        Ok(store)
    }

    pub async fn seed_from_dir(&self, seed_dir: &Path) -> anyhow::Result<usize> {
        if !seed_dir.is_dir() {
            return Ok(0);
        }
        let mut tarballs: Vec<PathBuf> = fs::read_dir(seed_dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.ends_with(".tar.gz"))
            })
            .collect();
        tarballs.sort();

        let mut ingested = 0usize;
        for tb in tarballs {
            let bytes = fs::read(&tb)?;
            let sha = hex::encode(Sha256::digest(&bytes));
            let already = {
                let idx = self.index.read().await;
                idx.packages
                    .values()
                    .flatten()
                    .any(|v| v.tarball_sha256 == sha)
            };
            if already {
                continue;
            }
            let stub_override = find_sidecar_stub(&tb)?;
            self.ingest_tarball_bytes(&bytes, stub_override.as_deref())
                .await?;
            ingested += 1;
        }
        Ok(ingested)
    }

    pub async fn ingest_tarball_bytes(
        &self,
        bytes: &[u8],
        external_stub: Option<&str>,
    ) -> anyhow::Result<RegistryPackageVersion> {
        self.ingest_tarball_bytes_with_provenance(bytes, external_stub, None, false)
            .await
    }

    pub async fn ingest_tarball_bytes_with_provenance(
        &self,
        bytes: &[u8],
        external_stub: Option<&str>,
        provenance: Option<PackageProvenance>,
        allow_s2_prebuilt: bool,
    ) -> anyhow::Result<RegistryPackageVersion> {
        anyhow::ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_PUBLISH_BYTES,
            "tarball size {} out of bounds (1..={MAX_PUBLISH_BYTES})",
            bytes.len()
        );
        let tarball_sha256 = hex::encode(Sha256::digest(bytes));
        let inspected =
            inspect_tarball_with_options(bytes, MAX_DECOMPRESSED_BYTES, allow_s2_prebuilt)?;
        let desc = &inspected.desc;
        ensure_package_allowed(&desc.package)?;

        // Check duplicate (name, version) under index write lock BEFORE writing any files to disk
        let mut idx = self.index.write().await;
        if let Some(existing) = idx
            .packages
            .get(&desc.package)
            .and_then(|vs| vs.iter().find(|v| v.version == desc.version))
        {
            if existing.tarball_sha256 == tarball_sha256 {
                return Ok(existing.clone());
            }
            bail!(
                "CONFLICT: {} {} already published with different sha256 ({})",
                desc.package,
                desc.version,
                existing.tarball_sha256
            );
        }

        let cas_rel = format!("cas/{tarball_sha256}.tar.gz");
        let cas_abs = self.data_dir.join(&cas_rel);
        write_atomic_bytes(&cas_abs, bytes)?;

        let contrib_filename = format!("{}_{}.tar.gz", desc.package, desc.version);
        let contrib_abs = self
            .data_dir
            .join("src")
            .join("contrib")
            .join(&contrib_filename);
        write_atomic_bytes(&contrib_abs, bytes)?;

        let stub_content = inspected.embedded_stub.as_deref().or(external_stub);
        let (d_xr_sha256, stub_path) = if let Some(stub) = stub_content {
            let sha = hex::encode(Sha256::digest(stub.as_bytes()));
            let rel = format!(
                "stubs/{}/{}/{}.d.xr",
                desc.package, desc.version, desc.package
            );
            write_atomic_bytes(&self.data_dir.join(&rel), stub.as_bytes())?;
            (Some(sha), Some(rel))
        } else {
            (None, None)
        };

        let prov = provenance.unwrap_or_default();
        let entry = RegistryPackageVersion {
            name: desc.package.clone(),
            cli_alias: to_cli_alias(&desc.package),
            version: desc.version.clone(),
            title: desc.title.clone(),
            license: desc.license.clone(),
            needs_compilation: desc.needs_compilation.clone(),
            depends: desc.depends.clone(),
            imports: desc.imports.clone(),
            suggests: desc.suggests.clone(),
            linking_to: desc.linking_to.clone(),
            tarball_sha256,
            tree_sha256: inspected.tree_sha256,
            d_xr_sha256,
            tarball_path: cas_rel,
            stub_path,
            size_bytes: bytes.len() as u64,
            submission_id: prov.submission_id,
            audit_sha256: prov.audit_sha256,
            signing_payload: prov.signing_payload,
            signer_pubkey_hex: prov.signer_pubkey_hex,
            signature_hex: prov.signature_hex,
        };

        let versions = idx.packages.entry(entry.name.clone()).or_default();
        versions.push(entry.clone());
        versions.sort_by(|a, b| compare_version_strs(&a.version, &b.version));
        self.write_index_and_packages(&idx)?;
        Ok(entry)
    }

    pub async fn ingest_windows_zip_bytes(
        &self,
        r_minor: &str,
        bytes: &[u8],
    ) -> anyhow::Result<WindowsBinaryVersion> {
        self.ingest_windows_zip_bytes_with_provenance(r_minor, bytes, None)
            .await
    }

    pub async fn ingest_windows_zip_bytes_with_provenance(
        &self,
        r_minor: &str,
        bytes: &[u8],
        provenance: Option<PackageProvenance>,
    ) -> anyhow::Result<WindowsBinaryVersion> {
        validate_r_minor(r_minor)?;
        anyhow::ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_PUBLISH_BYTES,
            "Windows zip size {} out of bounds (1..={MAX_PUBLISH_BYTES})",
            bytes.len()
        );
        let desc = inspect_windows_zip(bytes)?;
        ensure_package_allowed(&desc.package)?;

        // Require matching (name, version) in index.json before accepting Windows binary
        {
            let idx = self.index.read().await;
            let source_exists = idx
                .packages
                .get(&desc.package)
                .is_some_and(|vs| vs.iter().any(|v| v.version == desc.version));
            anyhow::ensure!(
                source_exists,
                "source package {} {} must be published in index.json before Windows binary upload",
                desc.package,
                desc.version
            );
        }

        let zip_sha256 = hex::encode(Sha256::digest(bytes));

        // Check duplicate (name, version) under windows_index write lock BEFORE writing to disk
        let mut widx = self.windows_index.write().await;
        if let Some(existing) = widx
            .by_r_minor
            .get(r_minor)
            .and_then(|by_pkg| by_pkg.get(&desc.package))
            .and_then(|vs| vs.iter().find(|v| v.version == desc.version))
        {
            if existing.zip_sha256 == zip_sha256 {
                return Ok(existing.clone());
            }
            bail!(
                "CONFLICT: Windows binary {} {} for R {} already published with different sha256",
                desc.package,
                desc.version,
                r_minor
            );
        }

        let zip_name = format!("{}_{}.zip", desc.package, desc.version);
        let zip_rel = format!("bin/windows/contrib/{r_minor}/{zip_name}");
        write_atomic_bytes(&self.data_dir.join(&zip_rel), bytes)?;

        let prov = provenance.unwrap_or_default();
        let entry = WindowsBinaryVersion {
            r_minor: r_minor.to_string(),
            name: desc.package.clone(),
            version: desc.version.clone(),
            license: desc.license,
            needs_compilation: desc.needs_compilation,
            depends: desc.depends,
            imports: desc.imports,
            suggests: desc.suggests,
            linking_to: desc.linking_to,
            zip_sha256,
            zip_path: zip_rel,
            size_bytes: bytes.len() as u64,
            signing_payload: prov.signing_payload,
            signer_pubkey_hex: prov.signer_pubkey_hex,
            signature_hex: prov.signature_hex,
        };

        let by_pkg = widx.by_r_minor.entry(r_minor.to_string()).or_default();
        let versions = by_pkg.entry(entry.name.clone()).or_default();
        versions.push(entry.clone());
        versions.sort_by(|a, b| compare_version_strs(&a.version, &b.version));
        self.write_windows_index_and_packages(r_minor, &widx)?;
        Ok(entry)
    }

    pub fn verify_store(&self) -> anyhow::Result<usize> {
        let idx = self.index.blocking_read();
        let widx = self.windows_index.blocking_read();
        verify_index_entries(&self.data_dir, &idx, &widx)
    }

    pub async fn verify_store_async(&self) -> anyhow::Result<usize> {
        let idx = self.index.read().await;
        let widx = self.windows_index.read().await;
        verify_index_entries(&self.data_dir, &idx, &widx)
    }

    fn write_index_and_packages(&self, idx: &RegistryIndex) -> anyhow::Result<()> {
        let index_json = serde_json::to_string_pretty(idx)?;
        write_atomic_bytes(&self.data_dir.join("index.json"), index_json.as_bytes())?;

        let mut stanzas = Vec::new();
        for versions in idx.packages.values() {
            let Some(latest) = versions.last() else {
                continue;
            };
            let parsed = ParsedDescription {
                package: latest.name.clone(),
                version: latest.version.clone(),
                title: latest.title.clone(),
                license: latest.license.clone(),
                needs_compilation: latest.needs_compilation.clone(),
                depends: latest.depends.clone(),
                imports: latest.imports.clone(),
                suggests: latest.suggests.clone(),
                linking_to: latest.linking_to.clone(),
            };
            let prov = PackageProvenance {
                submission_id: latest.submission_id.clone(),
                audit_sha256: latest.audit_sha256.clone(),
                signing_payload: latest.signing_payload.clone(),
                signer_pubkey_hex: latest.signer_pubkey_hex.clone(),
                signature_hex: latest.signature_hex.clone(),
            };
            let file_name = format!("{}_{}.tar.gz", latest.name, latest.version);
            stanzas.push(format_cran_packages_entry_with_provenance(
                &parsed,
                Some(&latest.tarball_sha256),
                &file_name,
                Some(&prov),
            ));
        }
        let packages_txt = if stanzas.is_empty() {
            String::new()
        } else {
            format!("{}\n", stanzas.join("\n\n"))
        };
        let contrib_dir = self.data_dir.join("src").join("contrib");
        write_packages_pair(&contrib_dir, &packages_txt)
    }

    fn write_windows_index_and_packages(
        &self,
        r_minor: &str,
        widx: &WindowsBinaryIndex,
    ) -> anyhow::Result<()> {
        let json = serde_json::to_string_pretty(widx)?;
        write_atomic_bytes(&self.data_dir.join("windows_index.json"), json.as_bytes())?;
        let Some(by_pkg) = widx.by_r_minor.get(r_minor) else {
            return Ok(());
        };
        let mut stanzas = Vec::new();
        for versions in by_pkg.values() {
            let Some(latest) = versions.last() else {
                continue;
            };
            let parsed = ParsedDescription {
                package: latest.name.clone(),
                version: latest.version.clone(),
                title: latest.name.clone(),
                license: latest.license.clone(),
                needs_compilation: latest.needs_compilation.clone(),
                depends: latest.depends.clone(),
                imports: latest.imports.clone(),
                suggests: latest.suggests.clone(),
                linking_to: latest.linking_to.clone(),
            };
            let prov = PackageProvenance {
                submission_id: None,
                audit_sha256: None,
                signing_payload: latest.signing_payload.clone(),
                signer_pubkey_hex: latest.signer_pubkey_hex.clone(),
                signature_hex: latest.signature_hex.clone(),
            };
            let file_name = format!("{}_{}.zip", latest.name, latest.version);
            stanzas.push(format_cran_packages_entry_with_provenance(
                &parsed,
                Some(&latest.zip_sha256),
                &file_name,
                Some(&prov),
            ));
        }
        let packages_txt = if stanzas.is_empty() {
            String::new()
        } else {
            format!("{}\n", stanzas.join("\n\n"))
        };
        let win_dir = self
            .data_dir
            .join("bin")
            .join("windows")
            .join("contrib")
            .join(r_minor);
        write_packages_pair(&win_dir, &packages_txt)
    }
}

fn verify_index_entries(
    data_dir: &Path,
    idx: &RegistryIndex,
    widx: &WindowsBinaryIndex,
) -> anyhow::Result<usize> {
    let mut count = 0usize;
    for versions in idx.packages.values() {
        for v in versions {
            ensure_package_allowed(&v.name)?;
            let cas_bytes = fs::read(data_dir.join(&v.tarball_path))
                .with_context(|| format!("missing CAS tarball for {} {}", v.name, v.version))?;
            let sha = hex::encode(Sha256::digest(&cas_bytes));
            anyhow::ensure!(
                sha == v.tarball_sha256,
                "CAS SHA-256 mismatch for {} {}",
                v.name,
                v.version
            );
            count += 1;
        }
    }
    for (r_minor, by_pkg) in &widx.by_r_minor {
        for versions in by_pkg.values() {
            for v in versions {
                ensure_package_allowed(&v.name)?;
                let zip_bytes = fs::read(data_dir.join(&v.zip_path)).with_context(|| {
                    format!(
                        "missing Windows binary zip for {} {} (R {})",
                        v.name, v.version, r_minor
                    )
                })?;
                let sha = hex::encode(Sha256::digest(&zip_bytes));
                anyhow::ensure!(
                    sha == v.zip_sha256,
                    "Windows binary SHA-256 mismatch for {} {} (R {})",
                    v.name,
                    v.version,
                    r_minor
                );
            }
        }
    }
    Ok(count)
}

fn write_packages_pair(dir: &Path, packages_txt: &str) -> anyhow::Result<()> {
    write_atomic_bytes(&dir.join("PACKAGES"), packages_txt.as_bytes())?;
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(packages_txt.as_bytes())?;
    let gz_bytes = gz.finish()?;
    write_atomic_bytes(&dir.join("PACKAGES.gz"), &gz_bytes)
}

fn compare_version_strs(a: &str, b: &str) -> std::cmp::Ordering {
    match (CranVersion::parse(a), CranVersion::parse(b)) {
        (Ok(va), Ok(vb)) => va.cmp(&vb),
        _ => a.cmp(b),
    }
}

pub use crate::archive_inspect::*;
