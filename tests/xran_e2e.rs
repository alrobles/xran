//! E2E tests for XRAN dual CRAN + uv-for-xr registry.

use std::io::{Cursor, Write};
use std::sync::Arc;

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
use xran::store::{RegistryIndex, RegistryStore, inspect_tarball};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn build_test_tarball(pkg: &str, version: &str, stub: Option<&str>) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_buf);
        let desc = format!(
            "Package: {pkg}\nVersion: {version}\nTitle: Test Package\nLicense: MIT\nNeedsCompilation: no\n"
        );
        append_file(&mut builder, &format!("{pkg}/DESCRIPTION"), desc.as_bytes());
        append_file(
            &mut builder,
            &format!("{pkg}/NAMESPACE"),
            b"export(hello)\n",
        );
        append_file(
            &mut builder,
            &format!("{pkg}/R/hello.R"),
            b"hello <- function(x) x + 1\n",
        );
        if let Some(s) = stub {
            append_file(
                &mut builder,
                &format!("{pkg}/inst/stubs/{pkg}.d.xr"),
                s.as_bytes(),
            );
        }
        builder.finish().expect("finish tar");
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).expect("gzip tar");
    gz.finish().expect("finish gz")
}

fn append_file<W: Write>(builder: &mut Builder<W>, path: &str, data: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, data)
        .expect("append");
}

#[tokio::test]
async fn xran_dual_api_seed_publish_and_guard_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let seed_dir = tmp.path().join("seed");
    std::fs::create_dir_all(&seed_dir).expect("seed dir");

    let tb = build_test_tarball(
        "ucminfrust.xr",
        "0.1.0",
        Some("ucminf <- function(par: Numeric!na) Any { par }\n"),
    );
    std::fs::write(seed_dir.join("ucminfrust.xr_0.1.0.tar.gz"), &tb).expect("write seed");

    let store = Arc::new(RegistryStore::open(&data_dir).expect("open store"));
    let seeded = store.seed_from_dir(&seed_dir).await.expect("seed");
    assert_eq!(seeded, 1);

    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let pk_bytes = sk.verifying_key().to_bytes();
    let pk_hex = hex::encode(pk_bytes);

    let app = build_router(AppState {
        store: Arc::clone(&store),
        publish_token: None,
        submit_token: Some("submit-tok".to_string()),
        auditor_token: Some("audit-tok".to_string()),
        approver_token: Some("approve-tok".to_string()),
        allow_direct_publish: false,
        trusted_ed25519_pubkey: Some(pk_bytes),
    });

    // Alias -xr resolves to .xr
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/packages/ucminfrust-xr")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res.status(), StatusCode::OK);

    // Embedded stub served
    let res_stub = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/packages/ucminfrust-xr/0.1.0/stub.d.xr")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_stub.status(), StatusCode::OK);

    // CRAN PACKAGES.gz served
    let res_cran = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/src/contrib/PACKAGES.gz")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_cran.status(), StatusCode::OK);

    // Direct POST /api/v1/publish is disabled by default -> 403 FORBIDDEN even with approver token
    let tb2 = build_test_tarball("ucminfcpp.xr", "0.1.0", None);
    let res_direct_forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/publish")
                .header(header::AUTHORIZATION, "Bearer approve-tok")
                .body(Body::from(tb2.clone()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_direct_forbidden.status(), StatusCode::FORBIDDEN);

    // Full S0 -> S5 admission pipeline with role-separated tokens + Ed25519 persistence
    let res_sub_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/submissions")
                .header(header::AUTHORIZATION, "Bearer audit-tok")
                .body(Body::from(tb2.clone()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_sub_unauth.status(), StatusCode::UNAUTHORIZED);

    let res_s2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/submissions")
                .header(header::AUTHORIZATION, "Bearer submit-tok")
                .body(Body::from(tb2.clone()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_s2.status(), StatusCode::CREATED);
    let rec_s2: SubmissionRecord = serde_json::from_slice(
        &axum::body::to_bytes(res_s2.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rec_s2.state, SubmissionState::S2_AUTO_GATED);

    // GET /api/v1/submissions/{id} requires bearer auth
    let res_get_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/submissions/{}", rec_s2.submission_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_get_unauth.status(), StatusCode::UNAUTHORIZED);

    let res_get_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/submissions/{}", rec_s2.submission_id))
                .header(header::AUTHORIZATION, "Bearer submit-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_get_ok.status(), StatusCode::OK);

    // Same model_family for both auditors -> 422
    let res_same_family = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/submissions/{}/audit", rec_s2.submission_id))
                .header(header::AUTHORIZATION, "Bearer audit-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"audits":[{"auditor_id":"a1","model_family":"claude","verdict":"approve","summary":"ok"},{"auditor_id":"a2","model_family":"claude","verdict":"approve","summary":"ok"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_same_family.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2 distinct auditors + 2 distinct model_family -> S4
    let res_s4 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/submissions/{}/audit", rec_s2.submission_id))
                .header(header::AUTHORIZATION, "Bearer audit-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"audits":[{"auditor_id":"a1","model_family":"claude","verdict":"approve","summary":"ok"},{"auditor_id":"a2","model_family":"gemini","verdict":"approve","summary":"ok"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_s4.status(), StatusCode::OK);
    let rec_s4: SubmissionRecord = serde_json::from_slice(
        &axum::body::to_bytes(res_s4.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let payload = rec_s4.signing_payload.as_deref().unwrap();
    let sig_hex = hex::encode(sk.sign(payload.as_bytes()).to_bytes());

    // S4 -> S5 with approver token
    let res_s5 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/submissions/{}/approve",
                    rec_s2.submission_id
                ))
                .header(header::AUTHORIZATION, "Bearer approve-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"signer_pubkey_hex":"{pk_hex}","signature_hex":"{sig_hex}"}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_s5.status(), StatusCode::OK);
    let rec_s5: SubmissionRecord = serde_json::from_slice(
        &axum::body::to_bytes(res_s5.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rec_s5.state, SubmissionState::S5_PUBLISHED);
    // Quarantine artifact unlinked upon S5 promotion
    assert!(!data_dir.join(&rec_s5.quarantine_path).exists());

    // Ed25519 signature persisted in index.json
    let idx_json: RegistryIndex =
        serde_json::from_str(&std::fs::read_to_string(data_dir.join("index.json")).unwrap())
            .unwrap();
    let ver_entry = &idx_json.packages["ucminfcpp.xr"][0];
    assert_eq!(
        ver_entry.signer_pubkey_hex.as_deref(),
        Some(pk_hex.as_str())
    );
    assert_eq!(ver_entry.signature_hex.as_deref(), Some(sig_hex.as_str()));
    assert!(ver_entry.audit_sha256.is_some());

    // Ed25519 signature persisted in PACKAGES
    let packages_txt =
        std::fs::read_to_string(data_dir.join("src").join("contrib").join("PACKAGES")).unwrap();
    assert!(packages_txt.contains(&format!("X-XRAN-Signer-Pubkey: {pk_hex}")));
    assert!(packages_txt.contains(&format!("X-XRAN-Ed25519-Sig: {sig_hex}")));
    assert!(packages_txt.contains("X-XRAN-Audit-SHA256:"));

    // Ed25519 signature emitted in HTTP headers on tarball downloads
    let res_dl_api = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/packages/ucminfcpp.xr/0.1.0/tarball")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_dl_api.status(), StatusCode::OK);
    assert_eq!(
        res_dl_api
            .headers()
            .get("X-XRAN-Signer-Pubkey")
            .and_then(|v| v.to_str().ok()),
        Some(pk_hex.as_str())
    );
    assert_eq!(
        res_dl_api
            .headers()
            .get("X-XRAN-Ed25519-Sig")
            .and_then(|v| v.to_str().ok()),
        Some(sig_hex.as_str())
    );

    let res_dl_cran = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/src/contrib/ucminfcpp.xr_0.1.0.tar.gz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_dl_cran.status(), StatusCode::OK);
    assert_eq!(
        res_dl_cran
            .headers()
            .get("X-XRAN-Ed25519-Sig")
            .and_then(|v| v.to_str().ok()),
        Some(sig_hex.as_str())
    );

    // Pre-lock 409 non-clobber: conflicting tarball for ucminfcpp.xr 0.1.0 must NOT overwrite contrib file
    let contrib_path = data_dir
        .join("src")
        .join("contrib")
        .join("ucminfcpp.xr_0.1.0.tar.gz");
    let orig_bytes = std::fs::read(&contrib_path).unwrap();
    let tb2_conflict = build_test_tarball("ucminfcpp.xr", "0.1.0", Some("evil <- function() 1\n"));
    let conflict_err = store
        .ingest_tarball_bytes(&tb2_conflict, None)
        .await
        .unwrap_err();
    assert!(conflict_err.to_string().starts_with("CONFLICT:"));
    assert_eq!(std::fs::read(&contrib_path).unwrap(), orig_bytes);

    // Windows binary CRAN endpoints return 404 before any .zip is published
    let res_win_pkg = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/bin/windows/contrib/4.4/PACKAGES")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_win_pkg.status(), StatusCode::NOT_FOUND);

    let res_win_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/bin/windows/contrib/4.4/bad.tar.gz")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_win_bad.status(), StatusCode::BAD_REQUEST);

    // Forbidden package mdd rejected -> 422
    let tb_mdd = build_test_tarball("mdd", "0.1.0", None);
    let res_mdd = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/submissions")
                .header(header::AUTHORIZATION, "Bearer submit-tok")
                .body(Body::from(tb_mdd))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_mdd.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[test]
fn tree_sha256_matches_xr_pkg_cas_formula() {
    let mut tar_buf = Vec::new();
    let desc = b"Package: demo.xr\nVersion: 0.1.0\nTitle: T\nLicense: MIT\n";
    let r_code = b"f <- function() 1\n";
    {
        let mut builder = Builder::new(&mut tar_buf);
        append_file(&mut builder, "demo.xr/DESCRIPTION", desc);
        append_file(&mut builder, "demo.xr/R/f.R", r_code);
        builder.finish().unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).unwrap();
    let tgz = gz.finish().unwrap();

    let insp = inspect_tarball(&tgz).unwrap();
    let mut expected_hasher = Sha256::new();
    for (rel, content) in [
        ("demo.xr/DESCRIPTION", desc.as_slice()),
        ("demo.xr/R/f.R", r_code.as_slice()),
    ] {
        let digest = hex::encode(Sha256::digest(content));
        expected_hasher.update(rel.as_bytes());
        expected_hasher.update(b"\0");
        expected_hasher.update(content.len().to_string().as_bytes());
        expected_hasher.update(b"\0");
        expected_hasher.update(digest.as_bytes());
        expected_hasher.update(b"\n");
    }
    assert_eq!(insp.tree_sha256, hex::encode(expected_hasher.finalize()));
}

#[test]
fn inspect_tarball_rejects_binaries_and_magic_headers() {
    for (path, payload) in [
        ("bin.xr/src/evil.so", b"not-elf".as_slice()),
        ("bin.xr/src/evil.a", b"!<arch>\n".as_slice()),
        ("bin.xr/R/elf.R", b"\x7fELF\x02\x01\x01\x00".as_slice()),
        ("bin.xr/R/pe.R", b"MZ\x90\x00\x03\x00".as_slice()),
        ("bin.xr/R/macho.R", b"\xfe\xed\xfa\xcf\x00\x00".as_slice()),
    ] {
        let mut tar_buf = Vec::new();
        {
            let mut builder = Builder::new(&mut tar_buf);
            append_file(
                &mut builder,
                "bin.xr/DESCRIPTION",
                b"Package: bin.xr\nVersion: 0.1.0\nTitle: B\nLicense: MIT\n",
            );
            append_file(&mut builder, path, payload);
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        let tgz = gz.finish().unwrap();
        assert!(
            inspect_tarball(&tgz).is_err(),
            "expected inspect_tarball to reject {path}"
        );
    }
}

#[tokio::test]
async fn windows_zip_rejects_rtools_system_dlls() {
    let tmp = tempfile::tempdir().unwrap();
    let store = RegistryStore::open(tmp.path()).unwrap();
    let mut tar_buf = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_buf);
        append_file(
            &mut builder,
            "winbad.xr/DESCRIPTION",
            b"Package: winbad.xr\nVersion: 0.1.0\nTitle: W\nLicense: MIT\n",
        );
        builder.finish().unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).unwrap();
    store
        .ingest_tarball_bytes(&gz.finish().unwrap(), None)
        .await
        .unwrap();

    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        zw.start_file("winbad.xr/DESCRIPTION", opts).unwrap();
        zw.write_all(
            b"Package: winbad.xr\nVersion: 0.1.0\nTitle: W\nLicense: MIT\nNeedsCompilation: yes\n",
        )
        .unwrap();
        zw.start_file("winbad.xr/NAMESPACE", opts).unwrap();
        zw.write_all(b"export(f)\n").unwrap();
        zw.start_file("winbad.xr/libs/x64/winbad.xr.dll", opts)
            .unwrap();
        zw.write_all(b"MZ\x90\x00").unwrap();
        zw.start_file("winbad.xr/libs/x64/libstdc++-6.dll", opts)
            .unwrap();
        zw.write_all(b"MZ\x90\x00").unwrap();
        zw.finish().unwrap();
    }
    let err = store
        .ingest_windows_zip_bytes("4.4", &buf.into_inner())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Rtools system DLL"));
}
