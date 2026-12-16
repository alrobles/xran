//! `xran` CLI server, ingester, and verifier (`0% libR`).

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use xran::pipeline::decode_ed25519_pubkey_hex;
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
        #[arg(long, default_value = "XRAN_HUMAN_PUBKEY_HEX")]
        pubkey_env: String,
        #[arg(long, default_value_t = false)]
        unsafe_allow_direct_publish: bool,
        #[arg(long, default_value_t = false)]
        strict_role_tokens: bool,
    },
    /// Ingest a source tarball into an XRAN data directory
    Ingest {
        tarball: PathBuf,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(long)]
        stub: Option<PathBuf>,
    },
    /// Ingest a compiled Windows binary `.zip` into `/bin/windows/contrib/{r_minor}/`
    IngestWin {
        zip_file: PathBuf,
        #[arg(long)]
        r_minor: String,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
    /// Generate a fresh Ed25519 keypair for S4 -> S5 human approval
    Keygen,
    /// Sign an S4 canonical signing payload with an Ed25519 secret key
    Sign {
        #[arg(long)]
        secret_key_hex: Option<String>,
        #[arg(long)]
        secret_key_file: Option<PathBuf>,
        #[arg(long)]
        payload: String,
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
            pubkey_env,
            unsafe_allow_direct_publish,
            strict_role_tokens,
        } => {
            let store = Arc::new(RegistryStore::open(&data_dir)?);
            if let Some(ref sd) = seed_dir {
                let count = store.seed_from_dir(sd).await?;
                if count > 0 {
                    eprintln!("xran seeded {count} package(s) from {}", sd.display());
                }
            }
            let read_env = |name: &str| {
                std::env::var(name)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            };
            let publish_token = read_env(&token_env);
            let strict = strict_role_tokens
                || read_env("XRAN_STRICT_ROLE_TOKENS")
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let fallback = if strict { None } else { publish_token.clone() };
            let submit_token = read_env("XRAN_SUBMIT_TOKEN").or_else(|| fallback.clone());
            let auditor_token = read_env("XRAN_AUDITOR_TOKEN").or_else(|| fallback.clone());
            let approver_token = read_env("XRAN_APPROVER_TOKEN").or(fallback);

            let trusted_ed25519_pubkey = read_env(&pubkey_env)
                .map(|h| decode_ed25519_pubkey_hex(&h))
                .transpose()?;
            let app = build_router(AppState {
                store,
                publish_token,
                submit_token,
                auditor_token,
                approver_token,
                allow_direct_publish: unsafe_allow_direct_publish,
                trusted_ed25519_pubkey,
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
        Commands::IngestWin {
            zip_file,
            r_minor,
            data_dir,
        } => {
            let store = RegistryStore::open(&data_dir)?;
            let bytes = fs::read(&zip_file)
                .with_context(|| format!("failed to read {}", zip_file.display()))?;
            let entry = store.ingest_windows_zip_bytes(&r_minor, &bytes).await?;
            println!(
                "ingested windows {} {} for R {} ({})",
                entry.name, entry.version, entry.r_minor, entry.zip_sha256
            );
            Ok(())
        }
        Commands::Keygen => {
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed)
                .map_err(|e| anyhow::anyhow!("failed to sample random seed: {e}"))?;
            let sk = SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key();
            println!("secret_key_hex={}", hex::encode(sk.to_bytes()));
            println!("public_key_hex={}", hex::encode(pk.to_bytes()));
            Ok(())
        }
        Commands::Sign {
            secret_key_hex,
            secret_key_file,
            payload,
        } => {
            let raw_hex = if let Some(hex_val) = secret_key_hex {
                hex_val
            } else if let Some(path) = secret_key_file {
                fs::read_to_string(&path)
                    .with_context(|| format!("failed to read secret key file {}", path.display()))?
            } else if let Ok(env_val) = std::env::var("XRAN_SIGNING_KEY_HEX") {
                env_val
            } else {
                anyhow::bail!(
                    "provide --secret-key-hex, --secret-key-file, or XRAN_SIGNING_KEY_HEX"
                );
            };
            let sk_bytes = hex::decode(raw_hex.trim()).context("invalid secret key hex")?;
            anyhow::ensure!(sk_bytes.len() == 32, "secret key must be 32 bytes");
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&sk_bytes);
            let sk = SigningKey::from_bytes(&arr);
            let sig = sk.sign(payload.as_bytes());
            println!("signature_hex={}", hex::encode(sig.to_bytes()));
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
