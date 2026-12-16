//! Atomic CAS tarball store, `index.json`, `windows_index.json`, and CRAN `PACKAGES[.gz]` generator.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::Archive;
use tokio::sync::{Mutex, RwLock};
use zip::ZipArchive;

pub use crate::dcf::PackageProvenance;
use crate::dcf::{
    CranVersion, ParsedDescription, ensure_package_allowed,
    format_cran_packages_entry_with_provenance, parse_description_dcf, to_cli_alias,
    validate_archive_relpath, validate_r_minor,
};

pub const MAX_PUBLISH_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ARCHIVE_ENTRIES: usize = 4_096;
pub const MAX_EXPANSION_RATIO: u64 = 100;
const EXPANSION_GRACE_BYTES: u64 = 8 * 1024 * 1024;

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

pub struct InspectedTarball {
    pub desc: ParsedDescription,
    pub tree_sha256: String,
    pub embedded_stub: Option<String>,
}

struct LimitedReader<R> {
    inner: R,
    read_bytes: u64,
    limit: u64,
}

impl<R: Read> LimitedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            read_bytes: 0,
            limit,
        }
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.read_bytes);
        if remaining == 0 {
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? > 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("decompression limit exceeded ({} bytes)", self.limit),
                ));
            }
            return Ok(0);
        }
        let max_to_read = (buf.len() as u64).min(remaining) as usize;
        let n = self.inner.read(&mut buf[..max_to_read])?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        Ok(n)
    }
}

pub fn inspect_tarball(bytes: &[u8]) -> anyhow::Result<InspectedTarball> {
    inspect_tarball_with_options(bytes, MAX_DECOMPRESSED_BYTES, false)
}

pub fn inspect_tarball_with_limit(
    bytes: &[u8],
    max_decompressed_bytes: u64,
) -> anyhow::Result<InspectedTarball> {
    inspect_tarball_with_options(bytes, max_decompressed_bytes, false)
}

pub fn inspect_tarball_post_s2(bytes: &[u8]) -> anyhow::Result<InspectedTarball> {
    inspect_tarball_with_options(bytes, MAX_DECOMPRESSED_BYTES, true)
}

fn is_forbidden_binary_extension(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    [".so", ".dll", ".dylib", ".exe", ".o", ".obj", ".a", ".lib"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_canonical_s2_prebuilt_archive(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    parts.len() == 5
        && parts[1] == "src"
        && parts[2] == "prebuilt"
        && !parts[3].is_empty()
        && parts[4] == "libxr_native_kernels.a"
}

fn has_binary_magic_header(buf: &[u8]) -> Option<&'static str> {
    if buf.starts_with(b"\x7fELF") {
        return Some("ELF");
    }
    if buf.starts_with(b"MZ") && (buf.contains(&0) || std::str::from_utf8(buf).is_err()) {
        return Some("PE/MZ");
    }
    if buf.len() >= 4 {
        let magic: [u8; 4] = [buf[0], buf[1], buf[2], buf[3]];
        if matches!(
            u32::from_be_bytes(magic),
            0xfeed_face | 0xfeed_facf | 0xcafe_babe | 0xcefa_edfe | 0xcffa_edfe
        ) {
            return Some("Mach-O");
        }
    }
    None
}

pub fn inspect_tarball_with_options(
    bytes: &[u8],
    max_decompressed_bytes: u64,
    allow_s2_prebuilt: bool,
) -> anyhow::Result<InspectedTarball> {
    let ratio_cap = (bytes.len() as u64)
        .saturating_mul(MAX_EXPANSION_RATIO)
        .max(EXPANSION_GRACE_BYTES);
    let effective_limit = max_decompressed_bytes.min(ratio_cap);

    let gz = GzDecoder::new(bytes);
    let limited = LimitedReader::new(gz, effective_limit);
    let mut archive = Archive::new(limited);
    let mut file_hashes: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let mut description_raw: Option<String> = None;
    let mut embedded_stub: Option<String> = None;
    let mut has_src_files = false;
    let mut entry_count = 0usize;

    for entry in archive.entries()? {
        entry_count += 1;
        anyhow::ensure!(
            entry_count <= MAX_ARCHIVE_ENTRIES,
            "archive entry count exceeded {MAX_ARCHIVE_ENTRIES}"
        );
        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        let rel = entry
            .path()?
            .to_string_lossy()
            .replace('\\', "/")
            .trim_start_matches("./")
            .to_string();
        validate_archive_relpath(&rel)?;

        if entry_type.is_symlink() || entry_type.is_hard_link() {
            bail!("tarball contains disallowed link entry `{rel}`");
        }
        if !entry_type.is_file() {
            continue;
        }
        let declared_size = entry.header().size().unwrap_or(0);
        anyhow::ensure!(
            declared_size <= effective_limit,
            "tar entry `{rel}` size {declared_size} exceeds decompression limit {effective_limit}"
        );

        let is_s2_prebuilt = allow_s2_prebuilt && is_canonical_s2_prebuilt_archive(&rel);
        if is_forbidden_binary_extension(&rel) && !is_s2_prebuilt {
            bail!("tarball contains disallowed binary/object file `{rel}`");
        }

        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        if let Some(kind) = has_binary_magic_header(&buf) {
            bail!("tarball entry `{rel}` contains disallowed {kind} binary magic header");
        }

        let digest = hex::encode(Sha256::digest(&buf));
        file_hashes.insert(rel.clone(), (buf.len(), digest));

        let parts: Vec<&str> = rel.split('/').collect();
        if parts.len() >= 3 && parts[1] == "src" {
            has_src_files = true;
        }
        if parts.len() == 2 && parts[1] == "DESCRIPTION" {
            description_raw = Some(String::from_utf8(buf)?);
        } else if parts.len() == 4
            && parts[1] == "inst"
            && parts[2] == "stubs"
            && parts[3].ends_with(".d.xr")
        {
            embedded_stub = Some(String::from_utf8(buf)?);
        }
    }

    let raw_desc = description_raw.context("tarball missing `<pkg>/DESCRIPTION`")?;
    let mut desc = parse_description_dcf(&raw_desc)?;
    if has_src_files {
        desc.needs_compilation = "yes".to_string();
    }

    let mut tree_hasher = Sha256::new();
    for (rel, (size, digest)) in file_hashes {
        tree_hasher.update(rel.as_bytes());
        tree_hasher.update(b"\0");
        tree_hasher.update(size.to_string().as_bytes());
        tree_hasher.update(b"\0");
        tree_hasher.update(digest.as_bytes());
        tree_hasher.update(b"\n");
    }
    let tree_sha256 = hex::encode(tree_hasher.finalize());

    Ok(InspectedTarball {
        desc,
        tree_sha256,
        embedded_stub,
    })
}

pub fn inspect_windows_zip(bytes: &[u8]) -> anyhow::Result<ParsedDescription> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    anyhow::ensure!(
        archive.len() <= MAX_ARCHIVE_ENTRIES,
        "zip entry count exceeded {MAX_ARCHIVE_ENTRIES}"
    );
    let ratio_cap = (bytes.len() as u64)
        .saturating_mul(MAX_EXPANSION_RATIO)
        .max(EXPANSION_GRACE_BYTES);
    let effective_limit = MAX_DECOMPRESSED_BYTES.min(ratio_cap);
    let mut total_uncompressed = 0u64;
    let mut description_raw: Option<String> = None;
    let mut has_namespace_or_meta = false;
    let mut has_x64_dll = false;

    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        let rel = entry.name()?.replace('\\', "/");
        validate_archive_relpath(rel.trim_end_matches('/'))?;
        if entry.is_dir() {
            continue;
        }
        let budget = effective_limit.saturating_sub(total_uncompressed);
        anyhow::ensure!(
            entry.size() <= budget,
            "zip entry `{rel}` exceeds decompression limit"
        );
        let mut limited = LimitedReader::new(entry, budget);
        let mut buf = Vec::new();
        limited.read_to_end(&mut buf)?;
        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);

        let parts: Vec<&str> = rel.split('/').collect();
        if let Some(fname) = parts.last() {
            let lower_fname = fname.to_ascii_lowercase();
            if matches!(
                lower_fname.as_str(),
                "libstdc++-6.dll" | "libgcc_s_seh-1.dll" | "libwinpthread-1.dll"
            ) {
                bail!("Windows binary zip contains disallowed Rtools system DLL `{rel}`");
            }
        }
        if parts.len() == 4
            && parts[1] == "libs"
            && parts[2] == "x64"
            && parts[3].to_ascii_lowercase().ends_with(".dll")
        {
            anyhow::ensure!(
                buf.starts_with(b"MZ"),
                "Windows DLL `{rel}` missing valid PE MZ header"
            );
            has_x64_dll = true;
        }
        if parts.len() == 2 && parts[1] == "DESCRIPTION" {
            description_raw = Some(String::from_utf8(buf)?);
        } else if (parts.len() == 2 && parts[1] == "NAMESPACE")
            || (parts.len() == 3 && parts[1] == "Meta" && parts[2] == "package.rds")
        {
            has_namespace_or_meta = true;
        }
    }

    anyhow::ensure!(
        has_namespace_or_meta,
        "Windows binary zip missing `<pkg>/NAMESPACE` or `<pkg>/Meta/package.rds`"
    );
    let raw_desc = description_raw.context("Windows binary zip missing `<pkg>/DESCRIPTION`")?;
    let desc = parse_description_dcf(&raw_desc)?;
    if desc.needs_compilation.eq_ignore_ascii_case("yes") {
        anyhow::ensure!(
            has_x64_dll,
            "Windows binary zip with NeedsCompilation: yes must contain `libs/x64/*.dll`"
        );
    }
    Ok(desc)
}

fn find_sidecar_stub(tarball: &Path) -> anyhow::Result<Option<String>> {
    let Some(fname) = tarball.file_name().and_then(|s| s.to_str()) else {
        return Ok(None);
    };
    let stem = fname.strip_suffix(".tar.gz").unwrap_or(fname);
    let candidate_ver = tarball.with_file_name(format!("{stem}.d.xr"));
    if candidate_ver.is_file() {
        return Ok(Some(fs::read_to_string(candidate_ver)?));
    }
    if let Some((pkg, _)) = stem.split_once('_') {
        let candidate_pkg = tarball.with_file_name(format!("{pkg}.d.xr"));
        if candidate_pkg.is_file() {
            return Ok(Some(fs::read_to_string(candidate_pkg)?));
        }
    }
    Ok(None)
}

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let n = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp-xran-{}-{n}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}
