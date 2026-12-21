//! Archive inspection, gzip-bomb protection, Windows zip checks, and atomic file writes.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, bail};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tar::Archive;
use zip::ZipArchive;

use crate::dcf::{ParsedDescription, parse_description_dcf, validate_archive_relpath};
use crate::store::{
    EXPANSION_GRACE_BYTES, MAX_ARCHIVE_ENTRIES, MAX_DECOMPRESSED_BYTES, MAX_EXPANSION_RATIO,
};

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

pub(crate) fn find_sidecar_stub(tarball: &Path) -> anyhow::Result<Option<String>> {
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
