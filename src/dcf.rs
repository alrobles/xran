//! CRAN `DESCRIPTION` (DCF) parser, `CranVersion`, dependency bounds, and exclusion guard.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

const FORBIDDEN_PACKAGES: &[&str] = &["mdd", "mdddb", "mddmaps", "rosario"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CranVersion {
    pub raw: String,
    segs: Vec<u64>,
}

impl PartialEq for CranVersion {
    fn eq(&self, other: &Self) -> bool {
        self.segs == other.segs
    }
}

impl Eq for CranVersion {}

impl CranVersion {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        anyhow::ensure!(!trimmed.is_empty(), "empty CRAN version string");
        let mut segs = Vec::new();
        for part in trimmed.split(['.', '-']) {
            anyhow::ensure!(!part.is_empty(), "malformed CRAN version `{trimmed}`");
            let num: u64 = part.parse().with_context(|| {
                format!("invalid numeric segment `{part}` in version `{trimmed}`")
            })?;
            segs.push(num);
        }
        while segs.len() > 1 && segs.last() == Some(&0) {
            segs.pop();
        }
        Ok(Self {
            raw: trimmed.to_string(),
            segs,
        })
    }
}

impl Ord for CranVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.segs.cmp(&other.segs)
    }
}

impl PartialOrd for CranVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for CranVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VersionOp {
    Ge,
    Gt,
    Le,
    Lt,
    Eq,
    Ne,
}

impl fmt::Display for VersionOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ge => f.write_str(">="),
            Self::Gt => f.write_str(">"),
            Self::Le => f.write_str("<="),
            Self::Lt => f.write_str("<"),
            Self::Eq => f.write_str("=="),
            Self::Ne => f.write_str("!="),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepConstraint {
    pub name: String,
    pub op: Option<VersionOp>,
    pub version: Option<CranVersion>,
}

impl DepConstraint {
    #[must_use]
    pub fn to_dcf_string(&self) -> String {
        match (&self.op, &self.version) {
            (Some(op), Some(ver)) => format!("{} ({op} {ver})", self.name),
            _ => self.name.clone(),
        }
    }
}

pub fn parse_dep_spec(raw: &str) -> anyhow::Result<DepConstraint> {
    let trimmed = raw.trim();
    anyhow::ensure!(!trimmed.is_empty(), "empty dependency entry");
    let Some((name_part, rest)) = trimmed.split_once('(') else {
        return Ok(DepConstraint {
            name: trimmed.to_string(),
            op: None,
            version: None,
        });
    };
    let name = name_part.trim().to_string();
    anyhow::ensure!(!name.is_empty(), "missing package name in `{trimmed}`");
    let inner = rest
        .trim()
        .strip_suffix(')')
        .with_context(|| format!("unclosed '(' in dependency `{trimmed}`"))?
        .trim();
    let (op, ver_str) = if let Some(v) = inner.strip_prefix(">=") {
        (VersionOp::Ge, v)
    } else if let Some(v) = inner.strip_prefix("<=") {
        (VersionOp::Le, v)
    } else if let Some(v) = inner.strip_prefix("==") {
        (VersionOp::Eq, v)
    } else if let Some(v) = inner.strip_prefix("!=") {
        (VersionOp::Ne, v)
    } else if let Some(v) = inner.strip_prefix('>') {
        (VersionOp::Gt, v)
    } else if let Some(v) = inner.strip_prefix('<') {
        (VersionOp::Lt, v)
    } else if let Some(v) = inner.strip_prefix('=') {
        (VersionOp::Eq, v)
    } else {
        bail!("unsupported version operator in dependency `{trimmed}`");
    };
    let version = CranVersion::parse(ver_str)?;
    Ok(DepConstraint {
        name,
        op: Some(op),
        version: Some(version),
    })
}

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
    let _ = CranVersion::parse(&version)?;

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
        depends: parse_dep_list(fields.get("Depends").map(String::as_str))?,
        imports: parse_dep_list(fields.get("Imports").map(String::as_str))?,
        suggests: parse_dep_list(fields.get("Suggests").map(String::as_str))?,
        linking_to: parse_dep_list(fields.get("LinkingTo").map(String::as_str))?,
    })
}

fn parse_dep_list(raw: Option<&str>) -> anyhow::Result<Vec<String>> {
    let Some(text) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in text.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = parse_dep_spec(trimmed)?;
        out.push(parsed.to_dcf_string());
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageProvenance {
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

pub fn format_cran_packages_entry(
    pkg: &ParsedDescription,
    md5_or_sha_note: Option<&str>,
    file_name: &str,
) -> String {
    format_cran_packages_entry_with_provenance(pkg, md5_or_sha_note, file_name, None)
}

pub fn format_cran_packages_entry_with_provenance(
    pkg: &ParsedDescription,
    md5_or_sha_note: Option<&str>,
    file_name: &str,
    provenance: Option<&PackageProvenance>,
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
    if let Some(prov) = provenance {
        if let Some(ref audit_sha) = prov.audit_sha256 {
            lines.push(format!("X-XRAN-Audit-SHA256: {audit_sha}"));
        }
        if let Some(ref pk) = prov.signer_pubkey_hex {
            lines.push(format!("X-XRAN-Signer-Pubkey: {pk}"));
        }
        if let Some(ref sig) = prov.signature_hex {
            lines.push(format!("X-XRAN-Ed25519-Sig: {sig}"));
        }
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
pub fn validate_windows_zip_filename<'a>(
    r_minor: &str,
    filename: &'a str,
) -> anyhow::Result<&'a str> {
    validate_r_minor(r_minor)?;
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

pub fn validate_r_minor(r_minor: &str) -> anyhow::Result<()> {
    let valid_r = !r_minor.is_empty()
        && r_minor.len() <= 8
        && r_minor.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    anyhow::ensure!(
        valid_r && !r_minor.contains(".."),
        "invalid R minor version `{r_minor}`"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cran_version_orders_0_9_before_0_10_before_1_10() {
        let v09 = CranVersion::parse("0.9.0").unwrap();
        let v010 = CranVersion::parse("0.10.0").unwrap();
        let v10 = CranVersion::parse("1.0").unwrap();
        let v100 = CranVersion::parse("1.0.0").unwrap();
        let v110 = CranVersion::parse("1.10.0").unwrap();
        assert!(v09 < v010);
        assert!(v010 < v10);
        assert_eq!(v10, v100);
        assert!(v100 < v110);
    }

    #[test]
    fn dcf_preserves_full_version_bounds() {
        let raw = "Package: demo.xr\nVersion: 0.10.0\nTitle: Demo\nLicense: MIT\nDepends: R (>= 4.1.0)\nImports: core ( >= 0.10.0 ), utils\nLinkingTo: Rcpp,\n";
        let parsed = parse_description_dcf(raw).unwrap();
        assert_eq!(parsed.depends, vec!["R (>= 4.1.0)"]);
        assert_eq!(parsed.imports, vec!["core (>= 0.10.0)", "utils"]);
        assert_eq!(parsed.linking_to, vec!["Rcpp"]);
    }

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
