//! Gate G-E5 tests for XRAN `S2_AUTO_GATED` `@native -> XPtr` precompilation.

use std::io::Read;

use ed25519_dalek::{Signer, SigningKey};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use xran::pipeline::{AgentAuditRecord, ApproveRequest, SubmissionState};
use xran::store::RegistryStore;

fn build_native_pkg_tarball(pkg: &str, kernel_rs: &str) -> Vec<u8> {
    let mut tgz = Vec::new();
    {
        let enc = GzEncoder::new(&mut tgz, Compression::default());
        let mut tar = tar::Builder::new(enc);
        let desc =
            format!("Package: {pkg}\nVersion: 0.1.0\nTitle: Native Test\nNeedsCompilation: yes\n");
        let ns = format!("useDynLib({pkg}, .registration = TRUE)\nexport(fast_kernel)\n");
        let r_code = "fast_kernel <- function(x) .Call(\"C_xr_native_fast_kernel_xptr\")\n";

        for (rel, body) in [
            ("DESCRIPTION", desc.as_bytes()),
            ("NAMESPACE", ns.as_bytes()),
            ("R/fast.R", r_code.as_bytes()),
            ("src/xr_native_kernels.rs", kernel_rs.as_bytes()),
        ] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_mode(0o644);
            hdr.set_mtime(0);
            hdr.set_size(body.len() as u64);
            tar.append_data(&mut hdr, format!("{pkg}/{rel}"), body)
                .expect("append");
        }
        let enc = tar.into_inner().expect("finish tar");
        enc.finish().expect("finish gz");
    }
    tgz
}

#[tokio::test]
async fn gate_g_e5_s2_precompiles_valid_native_kernel_and_publishes_with_ed25519() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = RegistryStore::open(tmp.path()).expect("open store");

    let valid_kernel = r#"#![no_std]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }

#[unsafe(no_mangle)]
pub unsafe extern "C" fn xr_native_fast_kernel(n: usize, x: *const f64, out: *mut f64) -> i32 {
    if n > 0 && !x.is_null() && !out.is_null() {
        let xs = unsafe { core::slice::from_raw_parts(x, n) };
        let os = unsafe { core::slice::from_raw_parts_mut(out, n) };
        for i in 0..n {
            os[i] = xs[i] * 2.0 + 1.0;
        }
    }
    0
}
"#;
    let tgz = build_native_pkg_tarball("nativeg5", valid_kernel);
    let sub = store.submit_tarball(&tgz).expect("submit_tarball");
    assert_eq!(sub.state, SubmissionState::S2_AUTO_GATED);
    assert!(
        sub.s2_native_precompiled,
        "expected S2 rustc precompilation to succeed"
    );
    assert_eq!(
        sub.native_xptr_kernels,
        vec!["xr_native_fast_kernel".to_string()]
    );

    // Verify rewritten quarantined tarball embeds prebuilt staticlib
    let q_bytes = std::fs::read(tmp.path().join(&sub.quarantine_path)).expect("read quarantine");
    let mut dec = GzDecoder::new(q_bytes.as_slice());
    let mut tar_raw = Vec::new();
    dec.read_to_end(&mut tar_raw).expect("gunzip");
    let mut ar = tar::Archive::new(tar_raw.as_slice());
    let expected_prebuilt = format!(
        "nativeg5/src/prebuilt/{}/libxr_native_kernels.a",
        xran::native_s2::canonical_s2_target_id()
    );
    let mut found_prebuilt = false;
    for entry in ar.entries().expect("entries") {
        let entry = entry.expect("entry");
        if entry.path().expect("path").to_string_lossy() == expected_prebuilt {
            found_prebuilt = true;
            assert!(entry.size() > 100);
        }
    }
    assert!(found_prebuilt, "missing {expected_prebuilt} in S2 tarball");

    // Advance S2 -> S3 -> S4 -> S5_PUBLISHED with Ed25519
    let s4 = store
        .record_multiagent_audit(
            &sub.submission_id,
            vec![
                AgentAuditRecord {
                    auditor_id: "auditor-alpha".to_string(),
                    model_family: "claude".to_string(),
                    verdict: "approve".to_string(),
                    summary: "E2 lattice + no_std verified".to_string(),
                },
                AgentAuditRecord {
                    auditor_id: "auditor-gamma".to_string(),
                    model_family: "gemini".to_string(),
                    verdict: "approve".to_string(),
                    summary: "S2 precompiled XPtr verified".to_string(),
                },
            ],
        )
        .await
        .expect("S3/S4");
    assert_eq!(s4.state, SubmissionState::S4_AWAITING_HUMAN_ED25519);

    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let sig = sk.sign(s4.signing_payload.as_deref().unwrap().as_bytes());
    let s5 = store
        .approve_with_ed25519(
            &sub.submission_id,
            &pk,
            &ApproveRequest {
                signer_pubkey_hex: hex::encode(pk),
                signature_hex: hex::encode(sig.to_bytes()),
            },
        )
        .await
        .expect("S5");
    assert_eq!(s5.state, SubmissionState::S5_PUBLISHED);
}

#[test]
fn gate_g_e5_s2_rejects_broken_or_std_native_kernel() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = RegistryStore::open(tmp.path()).expect("open store");

    let broken_kernel = r#"#![no_std]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xr_native_bad(x: *const f64) -> i32 {
    syntax error here !!!
}
"#;
    let sub_bad = store
        .submit_tarball(&build_native_pkg_tarball("badnative", broken_kernel))
        .expect("submit broken");
    assert_eq!(sub_bad.state, SubmissionState::REJECTED);

    let std_kernel = r#"#![no_std]
use std::fs;
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xr_native_io() -> i32 { 0 }
"#;
    let sub_std = store
        .submit_tarball(&build_native_pkg_tarball("stdnative", std_kernel))
        .expect("submit std");
    assert_eq!(sub_std.state, SubmissionState::REJECTED);

    // Comment-bypass: #![no_std] only in comments must be rejected
    let comment_bypass = r#"// #![no_std]
/* #![no_std] */
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xr_native_bypass() -> i32 { 0 }
"#;
    let sub_comment = store
        .submit_tarball(&build_native_pkg_tarball("commentbypass", comment_bypass))
        .expect("submit comment bypass");
    assert_eq!(sub_comment.state, SubmissionState::REJECTED);

    // include_bytes! (with whitespace obfuscation) must be rejected
    let include_bytes_kernel = r#"#![no_std]
const SECRET: &[u8] = include_bytes ! ("/etc/passwd");
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xr_native_leak() -> i32 { SECRET.len() as i32 }
"#;
    let sub_inc = store
        .submit_tarball(&build_native_pkg_tarball("incbytes", include_bytes_kernel))
        .expect("submit include_bytes");
    assert_eq!(sub_inc.state, SubmissionState::REJECTED);

    // asm!, env!, #[link_section], proc_macro must be rejected
    for (pkg, bad_src) in [
        (
            "asmkern",
            "#![no_std]\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn xr_native_a() -> i32 { core::arch::asm!(\"nop\"); 0 }",
        ),
        (
            "envkern",
            "#![no_std]\nconst X: &str = env!(\"PATH\");\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn xr_native_e() -> i32 { X.len() as i32 }",
        ),
        (
            "linkkern",
            "#![no_std]\n#[link_section = \".init_array\"]\n#[unsafe(no_mangle)]\npub unsafe extern \"C\" fn xr_native_l() -> i32 { 0 }",
        ),
    ] {
        let sub = store
            .submit_tarball(&build_native_pkg_tarball(pkg, bad_src))
            .expect("submit adversarial");
        assert_eq!(
            sub.state,
            SubmissionState::REJECTED,
            "expected {pkg} to be REJECTED"
        );
    }

    // Default RegistryStore has allow_uncompiled_s2 == false (fail-closed)
    assert!(!store.allow_uncompiled_s2);
}
