//! Atomic CAS tarball store, `index.json`, and CRAN `PACKAGES[.gz]` generator.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::Archive;
use tokio::sync::RwLock;

use crate::dcf::{
    ParsedDescription, ensure_package_allowed, format_cran_packages_entry, parse_description_dcf,
    to_cli_alias, validate_archive_relpath,
};

pub const MAX_PUBLISH_BYTES: usize = 64 * 1024 * 1024;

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

pub struct RegistryStore {
    pub data_dir: PathBuf,
    pub index: RwLock<RegistryIndex>,
}

impl RegistryStore {
    pub fn open(data_dir: &Path) -> anyhow::Result<Self> {
        fs::create_dir_all(data_dir.join("cas"))?;
        fs::create_dir_all(data_dir.join("stubs"))?;
        fs::create_dir_all(data_dir.join("src").join("contrib"))?;
        for r_minor in ["4.4", "4.5"] {
            let win_dir = data_dir
                .join("bin")
                .join("windows")
                .join("contrib")
                .join(r_minor);
            fs::create_dir_all(&win_dir)?;
            let pkg_txt = win_dir.join("PACKAGES");
            let pkg_gz = win_dir.join("PACKAGES.gz");
            if !pkg_txt.is_file() {
                fs::write(&pkg_txt, b"")?;
            }
            if !pkg_gz.is_file() {
                let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                enc.write_all(b"")?;
                fs::write(&pkg_gz, enc.finish()?)?;
            }
        }

        let index_path = data_dir.join("index.json");
        let index = if index_path.is_file() {
            let raw = fs::read_to_string(&index_path)?;
            serde_json::from_str(&raw).context("failed to parse existing index.json")?
        } else {
            RegistryIndex::default()
        };

        let needs_init = !index_path.is_file();
        let store = Self {
            data_dir: data_dir.to_path_buf(),
            index: RwLock::new(index),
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
        anyhow::ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_PUBLISH_BYTES,
            "tarball size {} out of bounds (1..={MAX_PUBLISH_BYTES})",
            bytes.len()
        );
        let tarball_sha256 = hex::encode(Sha256::digest(bytes));
        let inspected = inspect_tarball(bytes)?;
        let desc = &inspected.desc;
        ensure_package_allowed(&desc.package)?;

        let cas_rel = format!("cas/{tarball_sha256}.tar.gz");
        let cas_abs = self.data_dir.join(&cas_rel);
        write_atomic_bytes(&cas_abs, bytes)?;

        let contrib_filename = format!("{}_{}.tar.gz", desc.package, desc.version);
        let contrib_abs = self.data_dir.join("src").join("contrib").join(&contrib_filename);
        write_atomic_bytes(&contrib_abs, bytes)?;

        let stub_content = inspected.embedded_stub.as_deref().or(external_stub);
        let (d_xr_sha256, stub_path) = if let Some(stub) = stub_content {
            let sha = hex::encode(Sha256::digest(stub.as_bytes()));
            let rel = format!("stubs/{}/{}/{}.d.xr", desc.package, desc.version, desc.package);
            write_atomic_bytes(&self.data_dir.join(&rel), stub.as_bytes())?;
            (Some(sha), Some(rel))
        } else {
            (None, None)
        };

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
        };

        let mut idx = self.index.write().await;
        let versions = idx.packages.entry(entry.name.clone()).or_default();
        if let Some(existing) = versions.iter().find(|v| v.version == entry.version) {
            if existing.tarball_sha256 == entry.tarball_sha256 {
                return Ok(existing.clone());
            }
            bail!(
                "CONFLICT: {} {} already published with different sha256 ({})",
                entry.name,
                entry.version,
                existing.tarball_sha256
            );
        }
        versions.push(entry.clone());
        versions.sort_by(|a, b| a.version.cmp(&b.version));
        self.write_index_and_packages(&idx)?;
        Ok(entry)
    }

    pub fn verify_store(&self) -> anyhow::Result<usize> {
        let idx = self.index.blocking_read();
        let mut count = 0usize;
        for versions in idx.packages.values() {
            for v in versions {
                ensure_package_allowed(&v.name)?;
                let cas_bytes = fs::read(self.data_dir.join(&v.tarball_path))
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
        Ok(count)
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
            let file_name = format!("{}_{}.tar.gz", latest.name, latest.version);
            stanzas.push(format_cran_packages_entry(
                &parsed,
                Some(&latest.tarball_sha256),
                &file_name,
            ));
        }
        let packages_txt = if stanzas.is_empty() {
            String::new()
        } else {
            format!("{}\n", stanzas.join("\n\n"))
        };
        let contrib_dir = self.data_dir.join("src").join("contrib");
        write_atomic_bytes(&contrib_dir.join("PACKAGES"), packages_txt.as_bytes())?;

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(packages_txt.as_bytes())?;
        let gz_bytes = gz.finish()?;
        write_atomic_bytes(&contrib_dir.join("PACKAGES.gz"), &gz_bytes)?;
        Ok(())
    }
}

struct InspectedTarball {
    desc: ParsedDescription,
    tree_sha256: String,
    embedded_stub: Option<String>,
}

fn inspect_tarball(bytes: &[u8]) -> anyhow::Result<InspectedTarball> {
    let gz = GzDecoder::new(bytes);
    let mut archive = Archive::new(gz);
    let mut file_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut description_raw: Option<String> = None;
    let mut embedded_stub: Option<String> = None;

    for entry in archive.entries()? {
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

        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        let digest = hex::encode(Sha256::digest(&buf));
        file_hashes.insert(rel.clone(), digest);

        let parts: Vec<&str> = rel.split('/').collect();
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
    let desc = parse_description_dcf(&raw_desc)?;

    let mut tree_hasher = Sha256::new();
    for (rel, digest) in file_hashes {
        tree_hasher.update(rel.as_bytes());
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

pub fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp-xran");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}
