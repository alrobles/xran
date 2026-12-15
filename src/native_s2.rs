//! XRAN `S2_AUTO_GATED` `@native -> XPtr` precompiler & static hygiene gate (`0% libR`).

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

use crate::store::MAX_DECOMPRESSED_BYTES;

#[derive(Debug, Clone, Default)]
pub struct NativeS2Report {
    pub native_xptr_kernels: Vec<String>,
    pub s2_native_precompiled: bool,
    pub rewritten_tarball: Option<Vec<u8>>,
}

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn create() -> anyhow::Result<Self> {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).map_err(|e| anyhow::anyhow!("getrandom failed: {e}"))?;
        let dir = std::env::temp_dir().join(format!("xran_s2_{}", hex::encode(nonce)));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn validate_native_kernel_source(src: &str) -> anyhow::Result<Vec<String>> {
    anyhow::ensure!(
        !src.trim().is_empty() && src.len() <= 1_048_576,
        "S2 @native kernel source size {} out of bounds",
        src.len()
    );
    anyhow::ensure!(
        src.contains("#![no_std]"),
        "S2 @native kernel src/xr_native_kernels.rs must declare #![no_std]"
    );
    for forbidden in [
        "use std::",
        "extern crate",
        "std::net",
        "std::fs",
        "std::process",
    ] {
        anyhow::ensure!(
            !src.contains(forbidden),
            "S2 @native kernel contains forbidden std/IO token `{forbidden}`"
        );
    }

    let mut kernels = BTreeSet::new();
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.split("fn ").nth(1)
            && let Some(sym) = rest.split('(').next()
        {
            let sym = sym.trim();
            if sym.starts_with("xr_native_") {
                kernels.insert(sym.to_string());
            }
        }
    }
    anyhow::ensure!(
        !kernels.is_empty(),
        "S2 @native kernel src/xr_native_kernels.rs exports no `xr_native_*` functions"
    );
    Ok(kernels.into_iter().collect())
}

fn compile_staticlib_if_rustc_present(src: &str) -> anyhow::Result<Option<Vec<u8>>> {
    let rustc_ok = Command::new("rustc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !rustc_ok {
        return Ok(None);
    }

    let tmp = TempWorkDir::create()?;
    let rs_path = tmp.0.join("xr_native_kernels.rs");
    let lib_path = tmp.0.join("libxr_native_kernels.a");
    fs::write(&rs_path, src.as_bytes())?;

    let out = Command::new("rustc")
        .args([
            "--edition=2021",
            "--crate-type=staticlib",
            "-C",
            "opt-level=3",
            "-C",
            "panic=abort",
            "-o",
        ])
        .arg(&lib_path)
        .arg(&rs_path)
        .output()
        .context("failed to invoke rustc for S2 @native precompilation")?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("S2 @native rustc compile failed: {}", stderr.trim());
    }

    let lib_bytes = fs::read(&lib_path).context("failed to read compiled staticlib")?;
    anyhow::ensure!(
        !lib_bytes.is_empty(),
        "S2 @native compiled staticlib is empty"
    );
    Ok(Some(lib_bytes))
}

fn scan_r_native_hints(r_src: &str, out: &mut BTreeSet<String>) {
    for line in r_src.lines() {
        if let Some(pos) = line.find("C_xr_native_") {
            let tail = &line[pos + "C_xr_native_".len()..];
            let name: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if let Some(stripped) = name.strip_suffix("_xptr") {
                out.insert(format!("xr_native_{stripped}"));
            }
        }
    }
}

pub fn process_s2_native_tarball(
    pkg_name: &str,
    orig_tarball_bytes: &[u8],
) -> anyhow::Result<NativeS2Report> {
    let gz = GzDecoder::new(orig_tarball_bytes);
    let mut limited = gz.take(MAX_DECOMPRESSED_BYTES + 1);
    let mut tar_bytes = Vec::new();
    limited.read_to_end(&mut tar_bytes)?;
    anyhow::ensure!(
        (tar_bytes.len() as u64) <= MAX_DECOMPRESSED_BYTES,
        "tarball exceeds MAX_DECOMPRESSED_BYTES"
    );

    let mut archive = tar::Archive::new(tar_bytes.as_slice());
    let mut entries: Vec<(String, Vec<u8>, u32, bool)> = Vec::new();
    let mut kernel_rs: Option<String> = None;
    let mut r_hint_kernels = BTreeSet::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path()?.to_string_lossy().replace('\\', "/");
        let is_dir = entry.header().entry_type().is_dir();
        let mode = entry.header().mode().unwrap_or(0o644);
        let mut data = Vec::new();
        if !is_dir {
            entry.read_to_end(&mut data)?;
        }
        let rel = raw_path
            .strip_prefix(&format!("{pkg_name}/"))
            .unwrap_or(&raw_path);
        if rel == "src/xr_native_kernels.rs" {
            kernel_rs = Some(
                String::from_utf8(data.clone())
                    .context("src/xr_native_kernels.rs must be UTF-8")?,
            );
        } else if (rel.starts_with("R/") || rel.starts_with("r/"))
            && (rel.ends_with(".R") || rel.ends_with(".r") || rel.ends_with(".xr"))
            && let Ok(txt) = std::str::from_utf8(&data)
        {
            scan_r_native_hints(txt, &mut r_hint_kernels);
        }
        entries.push((raw_path, data, mode, is_dir));
    }

    let Some(kernel_src) = kernel_rs else {
        return Ok(NativeS2Report {
            native_xptr_kernels: r_hint_kernels.into_iter().collect(),
            s2_native_precompiled: false,
            rewritten_tarball: None,
        });
    };

    let kernels = validate_native_kernel_source(&kernel_src)?;
    let Some(staticlib) = compile_staticlib_if_rustc_present(&kernel_src)? else {
        return Ok(NativeS2Report {
            native_xptr_kernels: kernels,
            s2_native_precompiled: false,
            rewritten_tarball: None,
        });
    };

    let prebuilt_rel = format!(
        "{pkg_name}/src/prebuilt/{}/libxr_native_kernels.a",
        std::env::consts::ARCH
    );
    let mut tgz_out = Vec::new();
    {
        let enc = GzEncoder::new(&mut tgz_out, Compression::default());
        let mut builder = tar::Builder::new(enc);
        for (path, data, mode, is_dir) in &entries {
            if path == &prebuilt_rel {
                continue;
            }
            let mut hdr = tar::Header::new_gnu();
            hdr.set_mode(*mode);
            hdr.set_mtime(0);
            if *is_dir {
                hdr.set_entry_type(tar::EntryType::Directory);
                hdr.set_size(0);
                builder.append_data(&mut hdr, path, std::io::empty())?;
            } else {
                hdr.set_entry_type(tar::EntryType::file());
                hdr.set_size(data.len() as u64);
                builder.append_data(&mut hdr, path, data.as_slice())?;
            }
        }
        let mut lib_hdr = tar::Header::new_gnu();
        lib_hdr.set_mode(0o644);
        lib_hdr.set_mtime(0);
        lib_hdr.set_entry_type(tar::EntryType::file());
        lib_hdr.set_size(staticlib.len() as u64);
        builder.append_data(&mut lib_hdr, &prebuilt_rel, staticlib.as_slice())?;
        let enc = builder.into_inner()?;
        enc.finish()?;
    }

    Ok(NativeS2Report {
        native_xptr_kernels: kernels,
        s2_native_precompiled: true,
        rewritten_tarball: Some(tgz_out),
    })
}
