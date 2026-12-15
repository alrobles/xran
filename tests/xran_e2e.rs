//! E2E tests for XRAN dual CRAN + uv-for-xr registry.

use std::io::Write;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use flate2::Compression;
use flate2::write::GzEncoder;
use tar::Builder;
use tower::ServiceExt;
use xran::routes::{AppState, build_router};
use xran::store::RegistryStore;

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
    builder.append_data(&mut header, path, data).expect("append");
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

    let app = build_router(AppState {
        store: Arc::clone(&store),
        publish_token: Some("secret-token".to_string()),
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

    // Publish without token -> 401
    let tb2 = build_test_tarball("ucminfcpp.xr", "0.1.0", None);
    let res_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/publish")
                .body(Body::from(tb2.clone()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_unauth.status(), StatusCode::UNAUTHORIZED);

    // Publish with valid token -> 200
    let res_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/publish")
                .header(header::AUTHORIZATION, "Bearer secret-token")
                .body(Body::from(tb2))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_ok.status(), StatusCode::OK);

    // Windows binary CRAN endpoints initialized & validated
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
    assert_eq!(res_win_pkg.status(), StatusCode::OK);

    let res_win_gz = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/bin/windows/contrib/4.4/PACKAGES.gz")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_win_gz.status(), StatusCode::OK);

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
                .uri("/api/v1/publish")
                .header(header::AUTHORIZATION, "Bearer secret-token")
                .body(Body::from(tb_mdd))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res_mdd.status(), StatusCode::UNPROCESSABLE_ENTITY);
}
