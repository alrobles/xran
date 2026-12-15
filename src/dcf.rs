//! CRAN `DESCRIPTION` (DCF) parser, package name normalizer, and exclusion guard.

use std::collections::BTreeMap;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

const FORBIDDEN_PACKAGES: &[&str] = &["mdd", "mdddb", "mddmaps", "rosario"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDescription {
    pub package: String,
    pub version: String,
    pub title: String,
    pub license: String,
    pub needs_compilation: String,
    pub depends: Vec<String>,
    pub imports: Vec<String>,
    pub suggests: Vec<String>,
    pub linking_to: Vec<String>,
}

/// Normalize `foo-xr` CLI/repo alias to canonical CRAN/`xr` package name `foo.xr`.
#[must_use]
pub fn normalize_xr_pkg_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(stem) = trimmed.strip_suffix("-xr")
        && !stem.is_empty()
        && is_valid_cran_pkg_name(&format!("{stem}.xr"))
    {
        return format!("{stem}.xr");
    }
    trimmed.to_string()
}

/// Convert `foo.xr` into its `-xr` CLI alias when applicable.
#[must_use]
pub fn to_cli_alias(pkg_name: &str) -> String {
    if let Some(stem) = pkg_name.strip_suffix(".xr") {
        format!("{stem}-xr")
    } else {
        pkg_name.to_string()
    }
}

/// Validate CRAN package name grammar (`^[A-Za-z][A-Za-z0-9.]*[A-Za-z0-9]$`, no `..`).
#[must_use]
pub fn is_valid_cran_pkg_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'.')
        && !name.contains("..")
}

/// Enforce exclusion of explicitly omitted legacy packages (`mdd*`, `rosario`).
pub fn ensure_package_allowed(name: &str) -> anyhow::Result<()> {
    let lower = name.trim().to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".xr")
        .or_else(|| lower.strip_suffix("-xr"))
        .unwrap_or(&lower);
    if FORBIDDEN_PACKAGES.contains(&lower.as_str()) || FORBIDDEN_PACKAGES.contains(&stem) {
        bail!("package `{name}` is explicitly excluded from XRAN");
    }
    Ok(())
}

/// Parse a CRAN DCF `DESCRIPTION` file (supporting multiline continuation lines).
pub fn parse_description_dcf(raw: &str) -> anyhow::Result<ParsedDescription> {
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut current_key: Option<String> = None;

    for line in raw.lines() {
        if line.trim().is_empty() {
            current_key = None;
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(ref key) = current_key
                && let Some(val) = fields.get_mut(key)
            {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    if !val.is_empty() {
                        val.push(' ');
                    }
                    val.push_str(trimmed);
                }
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            fields.insert(key.clone(), val);
            current_key = Some(key);
        }
    }

    let package = fields
        .get("Package")
        .map(String::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    anyhow::ensure!(!package.is_empty(), "DESCRIPTION missing `Package` field");
    anyhow::ensure!(
        is_valid_cran_pkg_name(&package),
        "invalid CRAN package name `{package}`"
    );
    ensure_package_allowed(&package)?;

    let version = fields
        .get("Version")
        .map(String::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    anyhow::ensure!(
        !version.is_empty(),
        "DESCRIPTION for `{package}` missing `Version`"
    );

    let title = fields
        .get("Title")
        .cloned()
        .unwrap_or_else(|| package.clone());
    let license = fields
        .get("License")
        .cloned()
        .unwrap_or_else(|| "MIT".to_string());
    let needs_compilation = fields
        .get("NeedsCompilation")
        .map(|s| {
            if s.eq_ignore_ascii_case("yes") {
                "yes"
            } else {
                "no"
            }
        })
        .unwrap_or("no")
        .to_string();

    Ok(ParsedDescription {
        package,
        version,
        title,
        license,
        needs_compilation,
        depends: parse_dep_list(fields.get("Depends").map(String::as_str)),
        imports: parse_dep_list(fields.get("Imports").map(String::as_str)),
        suggests: parse_dep_list(fields.get("Suggests").map(String::as_str)),
        linking_to: parse_dep_list(fields.get("LinkingTo").map(String::as_str)),
    })
}

fn parse_dep_list(raw: Option<&str>) -> Vec<String> {
    let Some(text) = raw else {
        return Vec::new();
    };
    text.split(',')
        .map(|item| {
            let trimmed = item.trim();
            trimmed
                .split('(')
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn format_cran_packages_entry(
    pkg: &ParsedDescription,
    md5_or_sha_note: Option<&str>,
    file_name: &str,
) -> String {
    let mut lines = vec![
        format!("Package: {}", pkg.package),
        format!("Version: {}", pkg.version),
    ];
    if !pkg.depends.is_empty() {
        lines.push(format!("Depends: {}", pkg.depends.join(", ")));
    }
    if !pkg.imports.is_empty() {
        lines.push(format!("Imports: {}", pkg.imports.join(", ")));
    }
    if !pkg.suggests.is_empty() {
        lines.push(format!("Suggests: {}", pkg.suggests.join(", ")));
    }
    if !pkg.linking_to.is_empty() {
        lines.push(format!("LinkingTo: {}", pkg.linking_to.join(", ")));
    }
    lines.push(format!("License: {}", pkg.license));
    lines.push(format!("NeedsCompilation: {}", pkg.needs_compilation));
    if let Some(sha) = md5_or_sha_note {
        lines.push(format!("X-XRAN-SHA256: {sha}"));
    }
    let standard_name = format!("{}_{}.tar.gz", pkg.package, pkg.version);
    if file_name != standard_name {
        lines.push(format!("File: {file_name}"));
    }
    lines.join("\n")
}

/// Reject unsafe archive paths (`..`, leading `/`, backslashes).
pub fn validate_archive_relpath(raw: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !raw.is_empty()
            && !raw.starts_with('/')
            && !raw.contains('\\')
            && !raw.split('/').any(|seg| seg == ".."),
        "unsafe archive entry path `{raw}`"
    );
    Ok(())
}

/// Extract safe `pkg_ver.tar.gz` stem check for `/src/contrib/{filename}`.
pub fn validate_contrib_filename(filename: &str) -> anyhow::Result<&str> {
    anyhow::ensure!(
        !filename.is_empty()
            && !filename.contains('/')
            && !filename.contains('\\')
            && !filename.contains("..")
            && filename.ends_with(".tar.gz"),
        "invalid contrib tarball filename `{filename}`"
    );
    filename
        .strip_suffix(".tar.gz")
        .context("missing .tar.gz suffix")?;
    Ok(filename)
}

/// Validate CRAN Windows binary contrib filename (`pkg_ver.zip`) and `r_minor` (`4.4`).
pub fn validate_windows_zip_filename<'a>(r_minor: &str, filename: &'a str) -> anyhow::Result<&'a str> {
    let valid_r = !r_minor.is_empty()
        && r_minor.len() <= 8
        && r_minor.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    anyhow::ensure!(
        valid_r && !r_minor.contains(".."),
        "invalid R minor version `{r_minor}`"
    );
    anyhow::ensure!(
        !filename.is_empty()
            && !filename.contains('/')
            && !filename.contains('\\')
            && !filename.contains("..")
            && filename.ends_with(".zip"),
        "invalid Windows binary filename `{filename}`"
    );
    Ok(filename)
}

#[cfg(test)]
mod tests {
    use super::validate_windows_zip_filename;

    #[test]
    fn validates_windows_zip_paths() {
        assert_eq!(
            validate_windows_zip_filename("4.4", "ucminfrust.xr_0.1.0.zip").unwrap(),
            "ucminfrust.xr_0.1.0.zip"
        );
        assert!(validate_windows_zip_filename("../etc", "a.zip").is_err());
        assert!(validate_windows_zip_filename("4.4", "../a.zip").is_err());
        assert!(validate_windows_zip_filename("4.4", "a.tar.gz").is_err());
    }
}
