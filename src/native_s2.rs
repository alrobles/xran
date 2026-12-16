//! XRAN `S2_AUTO_GATED` `@native -> XPtr` precompiler & static hygiene gate (`0% libR`).

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

use crate::store::MAX_DECOMPRESSED_BYTES;

const S2_COMPILE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Default)]
pub struct NativeS2Report {
    pub native_xptr_kernels: Vec<String>,
    pub s2_native_precompiled: bool,
    pub rewritten_tarball: Option<Vec<u8>>,
}

#[must_use]
pub fn canonical_s2_target_id() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("windows", "x86_64") => "windows-x86_64-gnu",
        ("macos", "aarch64") => "macos-aarch64",
        ("macos", "x86_64") => "macos-x86_64",
        _ => std::env::consts::ARCH,
    }
}

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn create() -> anyhow::Result<Self> {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).map_err(|e| anyhow::anyhow!("getrandom failed: {e}"))?;
        let dir = std::env::temp_dir().join(format!("xran_s2_{}", hex::encode(nonce)));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self(dir))
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Strip `//` line comments and nested `/* ... */` block comments from Rust source
/// while preserving string and raw-string literals.
fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        // Line comment
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if i < len && bytes[i] == b'\n' {
                out.push('\n');
                i += 1;
            }
            continue;
        }
        // Block comment (supports nesting)
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string literal: r#"..."# or r"..." (also br"..." / br#"..."#)
        if (bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'r'))
            && let Some((end_idx, slice)) = try_consume_raw_string(src, i)
        {
            out.push_str(slice);
            i = end_idx;
            continue;
        }
        // Regular string literal
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&src[start..i.min(len)]);
            continue;
        }
        // Copy next UTF-8 char
        let ch = src[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn try_consume_raw_string(src: &str, start: usize) -> Option<(usize, &str)> {
    let bytes = src.as_bytes();
    let mut j = start;
    if bytes[j] == b'b' {
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'r' {
        return None;
    }
    j += 1;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'"' {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut matched = 0usize;
            while matched < hashes
                && j + 1 + matched < bytes.len()
                && bytes[j + 1 + matched] == b'#'
            {
                matched += 1;
            }
            if matched == hashes {
                let end = j + 1 + hashes;
                return Some((end, &src[start..end]));
            }
        }
        j += 1;
    }
    None
}

pub fn validate_native_kernel_source(src: &str) -> anyhow::Result<Vec<String>> {
    anyhow::ensure!(
        !src.trim().is_empty() && src.len() <= 1_048_576,
        "S2 @native kernel source size {} out of bounds",
        src.len()
    );

    let stripped = strip_rust_comments(src);
    let space_norm: String = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    let no_ws: String = stripped.chars().filter(|c| !c.is_whitespace()).collect();

    anyhow::ensure!(
        no_ws.contains("#![no_std]"),
        "S2 @native kernel src/xr_native_kernels.rs must declare #![no_std]"
    );

    if space_norm.contains("extern crate") {
        bail!("S2 @native kernel contains forbidden token `extern crate`");
    }
    for forbidden in [
        "include_bytes!",
        "include_str!",
        "include!",
        "env!",
        "option_env!",
        "asm!",
        "global_asm!",
        "naked_asm!",
        "std::",
        "#[link",
        "#[export_name",
        "#[link_section",
        "proc_macro",
    ] {
        anyhow::ensure!(
            !no_ws.contains(forbidden),
            "S2 @native kernel contains forbidden token `{forbidden}`"
        );
    }

    let mut kernels = BTreeSet::new();
    for line in stripped.lines() {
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

fn bwrap_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        Command::new("bwrap")
            .args([
                "--unshare-all",
                "--die-with-parent",
                "--ro-bind",
                "/usr",
                "/usr",
                "/usr/bin/true",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn minimal_path_env() -> String {
    std::env::var("PATH").unwrap_or_else(|_| "/usr/local/cargo/bin:/usr/bin:/bin".to_string())
}

fn scrub_workdir_paths(stderr: &str, workdir: &Path) -> String {
    let wd = workdir.to_string_lossy();
    let mut s = stderr.replace(wd.as_ref(), "<workdir>");
    s = s.replace("/work/", "<workdir>/");
    s = s.replace("/work", "<workdir>");
    s
}

fn compile_staticlib_if_rustc_present(
    src: &str,
    allow_uncompiled_s2: bool,
) -> anyhow::Result<Option<Vec<u8>>> {
    let rustc_ok = Command::new("rustc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !rustc_ok {
        if allow_uncompiled_s2 {
            return Ok(None);
        }
        bail!("S2 @native rustc compiler not available (fail-closed)");
    }

    let tmp = TempWorkDir::create()?;
    let rs_path = tmp.0.join("xr_native_kernels.rs");
    let lib_path = tmp.0.join("libxr_native_kernels.a");
    let stderr_path = tmp.0.join("rustc.stderr");
    fs::write(&rs_path, src.as_bytes())?;
    let stderr_file = fs::File::create(&stderr_path)?;

    let mut cmd = if bwrap_available() {
        let sysroot_out = Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()
            .context("failed to query rustc sysroot")?;
        let sysroot = String::from_utf8_lossy(&sysroot_out.stdout)
            .trim()
            .to_string();

        let mut c = Command::new("bwrap");
        c.env_clear();
        c.env("PATH", minimal_path_env());
        c.env("TMPDIR", "/work");
        c.args([
            "--unshare-all",
            "--die-with-parent",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind-try",
            "/lib",
            "/lib",
            "--ro-bind-try",
            "/lib64",
            "/lib64",
            "--ro-bind-try",
            "/etc/alternatives",
            "/etc/alternatives",
        ]);
        if !sysroot.is_empty() && !Path::new(&sysroot).starts_with("/usr") {
            c.arg("--ro-bind").arg(&sysroot).arg(&sysroot);
        }
        c.arg("--tmpfs")
            .arg("/tmp")
            .arg("--bind")
            .arg(&tmp.0)
            .arg("/work")
            .args([
                "--chdir",
                "/work",
                "rustc",
                "--edition=2024",
                "--crate-type=staticlib",
                "-C",
                "opt-level=3",
                "-C",
                "panic=abort",
                "-o",
                "/work/libxr_native_kernels.a",
                "/work/xr_native_kernels.rs",
            ]);
        c
    } else {
        let mut c = Command::new("rustc");
        c.env_clear();
        c.env("PATH", minimal_path_env());
        c.env("TMPDIR", &tmp.0);
        c.args([
            "--edition=2024",
            "--crate-type=staticlib",
            "-C",
            "opt-level=3",
            "-C",
            "panic=abort",
            "-o",
        ])
        .arg(&lib_path)
        .arg(&rs_path);
        c
    };

    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::from(stderr_file));

    let mut child = cmd
        .spawn()
        .context("failed to invoke rustc for S2 @native precompilation")?;
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if start.elapsed() >= S2_COMPILE_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "S2 @native rustc compile timed out after {}s",
                S2_COMPILE_TIMEOUT.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    if !status.success() {
        let raw_err = fs::read_to_string(&stderr_path).unwrap_or_default();
        let scrubbed = scrub_workdir_paths(&raw_err, &tmp.0);
        bail!("S2 @native rustc compile failed: {}", scrubbed.trim());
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
    process_s2_native_tarball_with_options(pkg_name, orig_tarball_bytes, false)
}

pub fn process_s2_native_tarball_with_options(
    pkg_name: &str,
    orig_tarball_bytes: &[u8],
    allow_uncompiled_s2: bool,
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
    let Some(staticlib) = compile_staticlib_if_rustc_present(&kernel_src, allow_uncompiled_s2)?
    else {
        return Ok(NativeS2Report {
            native_xptr_kernels: kernels,
            s2_native_precompiled: false,
            rewritten_tarball: None,
        });
    };

    let prebuilt_rel = format!(
        "{pkg_name}/src/prebuilt/{}/libxr_native_kernels.a",
        canonical_s2_target_id()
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
