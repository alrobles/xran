//! XRAN supply-chain admission pipeline:
//! `S0_SUBMITTED -> S1_QUARANTINED -> S2_AUTO_GATED -> S3_MULTIAGENT_AUDITED -> S4_AWAITING_HUMAN_ED25519 -> S5_PUBLISHED`.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, bail};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::dcf::ensure_package_allowed;
use crate::native_s2::process_s2_native_tarball_with_options;
use crate::store::{
    MAX_PUBLISH_BYTES, PackageProvenance, RegistryPackageVersion, RegistryStore, inspect_tarball,
    inspect_tarball_post_s2, write_atomic_bytes,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(non_camel_case_types)]
pub enum SubmissionState {
    S0_SUBMITTED,
    S1_QUARANTINED,
    S2_AUTO_GATED,
    S3_MULTIAGENT_AUDITED,
    S4_AWAITING_HUMAN_ED25519,
    S5_PUBLISHED,
    REJECTED,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentAuditRecord {
    pub auditor_id: String,
    #[serde(default)]
    pub model_family: String,
    pub verdict: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmissionRecord {
    pub submission_id: String,
    pub package: String,
    pub version: String,
    pub tarball_sha256: String,
    pub tree_sha256: String,
    pub quarantine_path: String,
    pub state: SubmissionState,
    pub transitions: Vec<SubmissionState>,
    #[serde(default)]
    pub audits: Vec<AgentAuditRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_payload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native_xptr_kernels: Vec<String>,
    #[serde(default)]
    pub s2_native_precompiled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_entry: Option<RegistryPackageVersion>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditRequest {
    pub audits: Vec<AgentAuditRecord>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApproveRequest {
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

pub fn decode_ed25519_pubkey_hex(hex_str: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).context("invalid Ed25519 public key hex")?;
    anyhow::ensure!(
        bytes.len() == 32,
        "Ed25519 public key must be 32 bytes (got {})",
        bytes.len()
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    let _ = VerifyingKey::from_bytes(&out).context("invalid Ed25519 public key point")?;
    Ok(out)
}

impl RegistryStore {
    pub fn submit_tarball(&self, bytes: &[u8]) -> anyhow::Result<SubmissionRecord> {
        anyhow::ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_PUBLISH_BYTES,
            "submission size {} out of bounds",
            bytes.len()
        );
        let tarball_sha256 = hex::encode(Sha256::digest(bytes));
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| anyhow::anyhow!("failed to sample submission id: {e}"))?;
        let submission_id = format!("sub-{}-{}", &tarball_sha256[..12], hex::encode(nonce));

        let quarantine_rel = format!("quarantine/{tarball_sha256}.tar.gz");
        write_atomic_bytes(&self.data_dir.join(&quarantine_rel), bytes)?;

        let mut rec = SubmissionRecord {
            submission_id: submission_id.clone(),
            package: String::new(),
            version: String::new(),
            tarball_sha256: tarball_sha256.clone(),
            tree_sha256: String::new(),
            quarantine_path: quarantine_rel,
            state: SubmissionState::S0_SUBMITTED,
            transitions: vec![
                SubmissionState::S0_SUBMITTED,
                SubmissionState::S1_QUARANTINED,
            ],
            audits: Vec::new(),
            audit_sha256: None,
            signing_payload: None,
            signer_pubkey_hex: None,
            signature_hex: None,
            native_xptr_kernels: Vec::new(),
            s2_native_precompiled: false,
            rejection_reason: None,
            published_entry: None,
        };
        rec.state = SubmissionState::S1_QUARANTINED;

        match inspect_tarball(bytes).and_then(|insp| {
            ensure_package_allowed(&insp.desc.package)?;
            let nat = process_s2_native_tarball_with_options(
                &insp.desc.package,
                bytes,
                self.allow_uncompiled_s2,
            )?;
            if let Some(ref rewritten) = nat.rewritten_tarball {
                let updated = inspect_tarball_post_s2(rewritten)?;
                Ok((updated, nat))
            } else {
                Ok((insp, nat))
            }
        }) {
            Ok((insp, nat)) => {
                rec.package = insp.desc.package;
                rec.version = insp.desc.version;
                rec.tree_sha256 = insp.tree_sha256;
                rec.native_xptr_kernels = nat.native_xptr_kernels;
                rec.s2_native_precompiled = nat.s2_native_precompiled;
                if let Some(rewritten) = nat.rewritten_tarball {
                    let new_sha = hex::encode(Sha256::digest(&rewritten));
                    let new_rel = format!("quarantine/{new_sha}.tar.gz");
                    write_atomic_bytes(&self.data_dir.join(&new_rel), &rewritten)?;
                    if new_rel != rec.quarantine_path {
                        let _ = fs::remove_file(self.data_dir.join(&rec.quarantine_path));
                    }
                    rec.tarball_sha256 = new_sha;
                    rec.quarantine_path = new_rel;
                }
                rec.state = SubmissionState::S2_AUTO_GATED;
                rec.transitions.push(SubmissionState::S2_AUTO_GATED);
            }
            Err(err) => {
                rec.state = SubmissionState::REJECTED;
                rec.transitions.push(SubmissionState::REJECTED);
                rec.rejection_reason = Some(format!("{err:#}"));
            }
        }
        self.save_submission(&rec)?;
        Ok(rec)
    }

    pub fn load_submission(&self, submission_id: &str) -> anyhow::Result<SubmissionRecord> {
        let p = self.submission_path(submission_id)?;
        let raw = fs::read_to_string(&p)
            .with_context(|| format!("submission `{submission_id}` not found"))?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub async fn record_multiagent_audit(
        &self,
        submission_id: &str,
        audits: Vec<AgentAuditRecord>,
    ) -> anyhow::Result<SubmissionRecord> {
        let _guard = self.submissions_lock.lock().await;
        let mut rec = self.load_submission(submission_id)?;
        anyhow::ensure!(
            rec.state == SubmissionState::S2_AUTO_GATED,
            "invalid state {:?} for audit (expected S2_AUTO_GATED)",
            rec.state
        );
        let mut approvers = BTreeSet::new();
        let mut model_families = BTreeSet::new();
        for a in &audits {
            anyhow::ensure!(
                !a.auditor_id.trim().is_empty(),
                "auditor_id must not be empty"
            );
            if a.verdict.eq_ignore_ascii_case("reject") {
                rec.state = SubmissionState::REJECTED;
                rec.transitions.push(SubmissionState::REJECTED);
                rec.rejection_reason = Some(format!("rejected by auditor {}", a.auditor_id));
                rec.audits = audits;
                self.save_submission(&rec)?;
                return Ok(rec);
            }
            anyhow::ensure!(
                a.verdict.eq_ignore_ascii_case("approve"),
                "invalid audit verdict `{}` (expected approve|reject)",
                a.verdict
            );
            anyhow::ensure!(
                !a.model_family.trim().is_empty(),
                "model_family must not be empty for approving auditor {}",
                a.auditor_id
            );
            approvers.insert(a.auditor_id.trim().to_string());
            model_families.insert(a.model_family.trim().to_ascii_lowercase());
        }
        anyhow::ensure!(
            approvers.len() >= 2,
            "S3 requires >= 2 distinct approving agent auditors (got {})",
            approvers.len()
        );
        anyhow::ensure!(
            model_families.len() >= 2,
            "S3 requires >= 2 distinct model_family values among approving auditors (got {})",
            model_families.len()
        );

        let audit_json = serde_json::to_string(&audits)?;
        let audit_sha256 = hex::encode(Sha256::digest(audit_json.as_bytes()));
        let signing_payload = format!(
            "xran-ed25519-v1:{}:{}:{}:{}:{}",
            rec.package, rec.version, rec.tarball_sha256, rec.tree_sha256, audit_sha256
        );
        rec.audits = audits;
        rec.audit_sha256 = Some(audit_sha256);
        rec.signing_payload = Some(signing_payload);
        rec.state = SubmissionState::S4_AWAITING_HUMAN_ED25519;
        rec.transitions.push(SubmissionState::S3_MULTIAGENT_AUDITED);
        rec.transitions
            .push(SubmissionState::S4_AWAITING_HUMAN_ED25519);
        self.save_submission(&rec)?;
        Ok(rec)
    }

    pub async fn approve_with_ed25519(
        &self,
        submission_id: &str,
        trusted_pubkey: &[u8; 32],
        req: &ApproveRequest,
    ) -> anyhow::Result<SubmissionRecord> {
        let _guard = self.submissions_lock.lock().await;
        let mut rec = self.load_submission(submission_id)?;
        anyhow::ensure!(
            rec.state == SubmissionState::S4_AWAITING_HUMAN_ED25519,
            "invalid state {:?} for Ed25519 approval (expected S4_AWAITING_HUMAN_ED25519)",
            rec.state
        );
        let provided_pk = decode_ed25519_pubkey_hex(&req.signer_pubkey_hex)?;
        anyhow::ensure!(
            &provided_pk == trusted_pubkey,
            "FORBIDDEN: signer public key does not match trusted human key"
        );
        let sig_bytes = hex::decode(req.signature_hex.trim()).context("invalid signature hex")?;
        anyhow::ensure!(
            sig_bytes.len() == 64,
            "Ed25519 signature must be 64 bytes (got {})",
            sig_bytes.len()
        );
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let signature = Signature::from_bytes(&sig_arr);
        let verifying_key = VerifyingKey::from_bytes(trusted_pubkey)?;
        let payload = rec
            .signing_payload
            .as_deref()
            .context("missing signing_payload")?;
        verifying_key
            .verify(payload.as_bytes(), &signature)
            .context("FORBIDDEN: Ed25519 signature verification failed")?;

        let quarantine_abs = self.data_dir.join(&rec.quarantine_path);
        let tb_bytes = fs::read(&quarantine_abs).context("quarantined tarball missing")?;
        let pk_hex = req.signer_pubkey_hex.trim().to_ascii_lowercase();
        let sig_hex = req.signature_hex.trim().to_ascii_lowercase();
        let prov = PackageProvenance {
            submission_id: Some(rec.submission_id.clone()),
            audit_sha256: rec.audit_sha256.clone(),
            signing_payload: rec.signing_payload.clone(),
            signer_pubkey_hex: Some(pk_hex.clone()),
            signature_hex: Some(sig_hex.clone()),
        };
        let published = self
            .ingest_tarball_bytes_with_provenance(
                &tb_bytes,
                None,
                Some(prov),
                rec.s2_native_precompiled,
            )
            .await?;
        let _ = fs::remove_file(&quarantine_abs);
        rec.signer_pubkey_hex = Some(pk_hex);
        rec.signature_hex = Some(sig_hex);
        rec.published_entry = Some(published);
        rec.state = SubmissionState::S5_PUBLISHED;
        rec.transitions.push(SubmissionState::S5_PUBLISHED);
        self.save_submission(&rec)?;
        Ok(rec)
    }

    fn submission_path(&self, submission_id: &str) -> anyhow::Result<PathBuf> {
        if submission_id.is_empty()
            || submission_id.contains('/')
            || submission_id.contains('\\')
            || submission_id.contains("..")
        {
            bail!("invalid submission_id `{submission_id}`");
        }
        Ok(self
            .data_dir
            .join("submissions")
            .join(format!("{submission_id}.json")))
    }

    fn save_submission(&self, rec: &SubmissionRecord) -> anyhow::Result<()> {
        let p = self.submission_path(&rec.submission_id)?;
        let json = serde_json::to_string_pretty(rec)?;
        write_atomic_bytes(&p, json.as_bytes())
    }
}
