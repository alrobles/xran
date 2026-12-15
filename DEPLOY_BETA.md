# Deploying XRAN on a Docker + Cloudflare Tunnel Host

`xran` ships pre-seeded with `seed-packages/` (`.tar.gz` source tarballs + `.d.xr` type stubs) so a fresh node can boot a full CRAN + `uv`-for-`xr` registry offline or behind a tunnel immediately after cloning.

## Quick Start

```bash
git clone https://github.com/alrobles/xran.git
cd xran
cp .env.example .env
# Optional: set XRAN_DATA_DIR=/path/to/persistent/xran-data and XRAN_PUBLISH_TOKEN=<secret> in .env
docker compose up -d --build
curl -fsS http://127.0.0.1:8788/healthz
```

On first start, `xran serve` automatically ingests all tarballs in `./seed-packages` into `${XRAN_DATA_DIR}` and rebuilds `/api/v1/index.json`, `/src/contrib/PACKAGES`, and `/src/contrib/PACKAGES.gz`.

## Client Usage

```bash
# uv-for-xr workflow
xr search --registry http://127.0.0.1:8788
xr add ucminfrust-xr --registry http://127.0.0.1:8788
xr sync --compile-r-lib

# Standard GNU R compatibility
Rscript -e 'install.packages("ucminfrust.xr", repos = "http://127.0.0.1:8788", type = "source")'
```
