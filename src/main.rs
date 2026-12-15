//! `xran` CLI server, ingester, and verifier (`0% libR`).

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};
use xran::routes::{AppState, build_router};
use xran::store::RegistryStore;

#[derive(Debug, Parser)]
#[command(name = "xran", version, about = "XRAN — Extended R Archive Network")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Serve dual CRAN + uv-for-xr registry HTTP API
    Serve {
        #[arg(long, default_value = "127.0.0.1:8788")]
        bind: SocketAddr,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(long)]
        seed_dir: Option<PathBuf>,
        #[arg(long, default_value = "XRAN_PUBLISH_TOKEN")]
        token_env: String,
    },
    /// Ingest a source tarball into an XRAN data directory
    Ingest {
        tarball: PathBuf,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(long)]
        stub: Option<PathBuf>,
    },
    /// Verify SHA-256 integrity of all tarballs in an XRAN data directory
    Verify {
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xran error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            bind,
            data_dir,
            seed_dir,
            token_env,
        } => {
            let store = Arc::new(RegistryStore::open(&data_dir)?);
            if let Some(ref sd) = seed_dir {
                let count = store.seed_from_dir(sd).await?;
                if count > 0 {
                    eprintln!("xran seeded {count} package(s) from {}", sd.display());
                }
            }
            let publish_token = std::env::var(&token_env)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let app = build_router(AppState {
                store,
                publish_token,
            });
            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .with_context(|| format!("failed to bind {bind}"))?;
            eprintln!("xran listening on http://{bind}");
            axum::serve(listener, app).await?;
            Ok(())
        }
        Commands::Ingest {
            tarball,
            data_dir,
            stub,
        } => {
            let store = RegistryStore::open(&data_dir)?;
            let bytes = fs::read(&tarball)
                .with_context(|| format!("failed to read {}", tarball.display()))?;
            let stub_text = stub.map(fs::read_to_string).transpose()?;
            let entry = store
                .ingest_tarball_bytes(&bytes, stub_text.as_deref())
                .await?;
            println!(
                "ingested {} {} ({})",
                entry.name, entry.version, entry.tarball_sha256
            );
            Ok(())
        }
        Commands::Verify { data_dir } => {
            let store = RegistryStore::open(&data_dir)?;
            let count = store.verify_store()?;
            println!("xran verify OK ({count} package tarballs verified)");
            Ok(())
        }
    }
}
