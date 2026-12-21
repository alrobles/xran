//! Gate G-E3 tests for XRAN supply-chain (`S0 -> S5` Ed25519, CranVersion,
//! `NeedsCompilation` physical inference, `< 50 ms` gzip-bomb guard, 22 seeds,
//! and verified Windows `.zip` binary ingestion).

use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use ed25519_dalek::{Signer, SigningKey};
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tar::Builder;
use tower::ServiceExt;
use xran::pipeline::{SubmissionRecord, SubmissionState};
use xran::routes::{AppState, build_router};
use xran::store::RegistryStore;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn append_tar_file<W: Write>(builder: &mut Builder<W>, path: &str, data: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, data)
        .expect("append");
}

fn build_pkg_tarball(pkg: &str, ver: &str, extra_desc: &str, with_src_c: bool) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_buf);
        let desc = format!(
            "Package: {pkg}\nVersion: {ver}\nTitle: Gate E3\nLicense: MIT\nNeedsCompilation: no\n{extra_desc}"
        );
        append_tar_file(&mut builder, &format!("{pkg}/DESCRIPTION"), desc.as_bytes());
        append_tar_file(
            &mut builder,
            &format!("{pkg}/NAMESPACE"),
            b"export(fn_e3)\n",
        );
        append_tar_file(
            &mut builder,
            &format!("{pkg}/R/fn.R"),
            b"fn_e3 <- function(x) x\n",
        );
        if with_src_c {
            append_tar_file(&mut builder, &format!("{pkg}/src/init.c"), b"int x = 1;\n");
        }
        builder.finish().unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).unwrap();
    gz.finish().unwrap()
}

fn build_win_zip(pkg: &str, ver: &str) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        zw.start_file(format!("{pkg}/DESCRIPTION"), opts).unwrap();
        zw.write_all(
            format!("Package: {pkg}\nVersion: {ver}\nTitle: WinBin\nLicense: MIT\nNeedsCompilation: yes\n")
                .as_bytes(),
        )
        .unwrap();
        zw.start_file(format!("{pkg}/NAMESPACE"), opts).unwrap();
        zw.write_all(b"export(fn_e3)\n").unwrap();
        zw.start_file(format!("{pkg}/libs/x64/{pkg}.dll"), opts)
            .unwrap();
        zw.write_all(b"MZ\x90\x00\x03\x00\x00\x00").unwrap();
        zw.finish().unwrap();
    }
    buf.into_inner()
}

#[tokio::test]
async fn gate_g_e3_cran_version_bounds_and_physical_needs_compilation() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(RegistryStore::open(tmp.path()).unwrap());

    for ver in ["0.10.0", "1.10.0", "0.9.0"] {
        let tb = build_pkg_tarball(
            "core.xr",
            ver,
            "Depends: R (>= 4.1.0)\nImports: depa (>= 0.10.0)\n",
            true,
        );
        let entry = store.ingest_tarball_bytes(&tb, None).await.unwrap();
        assert_eq!(entry.needs_compilation, "yes");
        assert_eq!(entry.depends, vec!["R (>= 4.1.0)"]);
        assert_eq!(entry.imports, vec!["depa (>= 0.10.0)"]);
    }

    let idx = store.index.read().await;
    let vers: Vec<&str> = idx.packages["core.xr"]
        .iter()
        .map(|v| v.version.as_str())
        .collect();
    assert_eq!(vers, vec!["0.9.0", "0.10.0", "1.10.0"]);
    drop(idx);

    let packages_txt =
        std::fs::read_to_string(tmp.path().join("src").join("contrib").join("PACKAGES")).unwrap();
    assert!(packages_txt.contains("Version: 1.10.0"));
    assert!(packages_txt.contains("Depends: R (>= 4.1.0)"));
    assert!(packages_txt.contains("Imports: depa (>= 0.10.0)"));
    assert!(packages_txt.contains("NeedsCompilation: yes"));
}

#[tokio::test]
async fn gate_g_e3_gzip_bomb_aborted_under_50ms() {
    let mut tar_buf = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_buf);
        let huge = vec![0u8; 80 * 1024 * 1024];
        append_tar_file(&mut builder, "bomb/big.bin", &huge);
        builder.finish().unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&tar_buf).unwrap();
    let bomb_bytes = gz.finish().unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let store = RegistryStore::open(tmp.path()).unwrap();
    // Warm up debug-build code paths before timing the <50ms abort SLA
    let _ = xran::store::inspect_tarball(&bomb_bytes);
    let t0 = Instant::now();
    let err = match xran::store::inspect_tarball(&bomb_bytes) {
        Err(e) => e,
        Ok(_) => panic!("expected gzip-bomb rejection"),
    };
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "gzip-bomb abort took {:?} (>= 50ms): {err}",
        elapsed
    );
    assert!(store.ingest_tarball_bytes(&bomb_bytes, None).await.is_err());
}

#[tokio::test]
async fn gate_g_e3_s0_to_s5_ed25519_admission_and_win_zip() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(RegistryStore::open(tmp.path()).unwrap());

    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk_bytes = sk.verifying_key().to_bytes();
    let pk_hex = hex::encode(pk_bytes);

    let app = build_router(AppState {
        store: Arc::clone(&store),
        publish_token: Some("tok".to_string()),
        submit_token: Some("tok".to_string()),
        auditor_token: Some("tok".to_string()),
        approver_token: Some("tok".to_string()),
        allow_direct_publish: false,
        trusted_ed25519_pubkey: Some(pk_bytes),
    });

    // S0 -> S1 -> S2
    let tb = build_pkg_tarball("admit.xr", "0.2.0", "", false);
    let res_s2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/submissions")
                .header(header::AUTHORIZATION, "Bearer tok")
                .body(Body::from(tb))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_s2.status(), StatusCode::CREATED);
    let body_s2 = axum::body::to_bytes(res_s2.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let rec_s2: SubmissionRecord = serde_json::from_slice(&body_s2).unwrap();
    assert_eq!(rec_s2.state, SubmissionState::S2_AUTO_GATED);

    // Must NOT be published yet!
    assert!(!store.index.read().await.packages.contains_key("admit.xr"));

    // Only 1 auditor -> rejected (422)
    let res_1aud = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/submissions/{}/audit",
                    rec_s2.submission_id
                ))
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"audits":[{"auditor_id":"agent-a","model_family":"claude","verdict":"approve","summary":"ok"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_1aud.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // >= 2 distinct auditors & >= 2 distinct model_family -> S3 -> S4_AWAITING_HUMAN_ED25519
    let res_s4 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/submissions/{}/audit", rec_s2.submission_id))
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"audits":[{"auditor_id":"agent-a","model_family":"claude","verdict":"approve","summary":"ok"},{"auditor_id":"agent-b","model_family":"gemini","verdict":"approve","summary":"ok"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_s4.status(), StatusCode::OK);
    let body_s4 = axum::body::to_bytes(res_s4.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let rec_s4: SubmissionRecord = serde_json::from_slice(&body_s4).unwrap();
    assert_eq!(rec_s4.state, SubmissionState::S4_AWAITING_HUMAN_ED25519);
    let payload = rec_s4.signing_payload.as_deref().unwrap();

    // Bad Ed25519 signature -> 403 FORBIDDEN
    let bad_sig = hex::encode([0u8; 64]);
    let res_bad_sig = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/submissions/{}/approve",
                    rec_s2.submission_id
                ))
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"signer_pubkey_hex":"{pk_hex}","signature_hex":"{bad_sig}"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_bad_sig.status(), StatusCode::FORBIDDEN);

    // Valid Ed25519 signature -> S5_PUBLISHED
    let good_sig = hex::encode(sk.sign(payload.as_bytes()).to_bytes());
    let res_s5 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/submissions/{}/approve",
                    rec_s2.submission_id
                ))
                .header(header::AUTHORIZATION, "Bearer tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"signer_pubkey_hex":"{pk_hex}","signature_hex":"{good_sig}"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_s5.status(), StatusCode::OK);
    let body_s5 = axum::body::to_bytes(res_s5.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let rec_s5: SubmissionRecord = serde_json::from_slice(&body_s5).unwrap();
    assert_eq!(rec_s5.state, SubmissionState::S5_PUBLISHED);
    assert!(store.index.read().await.packages.contains_key("admit.xr"));

    // Windows .zip ingestion -> signed + PACKAGES + .zip downloadable
    let zip_bytes = build_win_zip("admit.xr", "0.2.0");
    let zip_sha = hex::encode(Sha256::digest(&zip_bytes));
    let win_payload = format!("xran-winbin-ed25519-v1:admit.xr:0.2.0:4.4:{zip_sha}");
    let win_sig = hex::encode(sk.sign(win_payload.as_bytes()).to_bytes());
    let res_win_pub = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/publish/windows/4.4")
                .header(header::AUTHORIZATION, "Bearer tok")
                .header("X-XRAN-Signer-Pubkey", &pk_hex)
                .header("X-XRAN-Ed25519-Sig", &win_sig)
                .body(Body::from(zip_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_win_pub.status(), StatusCode::OK);
    assert_eq!(store.verify_store_async().await.unwrap(), 1);

    let res_win_pkgs = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/bin/windows/contrib/4.4/PACKAGES")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_win_pkgs.status(), StatusCode::OK);
    let pkgs_body = String::from_utf8(
        axum::body::to_bytes(res_win_pkgs.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(pkgs_body.contains("Package: admit.xr"));

    let res_win_zip = app
        .oneshot(
            Request::builder()
                .uri("/bin/windows/contrib/4.4/admit.xr_0.2.0.zip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_win_zip.status(), StatusCode::OK);
}

#[tokio::test]
async fn gate_g_e3_seeds_all_23_real_packages() {
    let seed_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("seed-packages");
    assert!(seed_dir.is_dir());
    let tmp = tempfile::tempdir().unwrap();
    let store = RegistryStore::open(tmp.path()).unwrap();
    let n = store.seed_from_dir(&seed_dir).await.unwrap();
    assert_eq!(n, 23, "expected 23 seed packages ingested");
    assert_eq!(store.verify_store_async().await.unwrap(), 23);
}
