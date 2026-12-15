# Benchmark Cuádruple PoC: `R` vs `xr` × `ucminfcpp` vs `ucminfrust` + `XRAN` (`uv`-for-`xr`)

## 1. Diseño Experimental (Factorial 2×2 + Gestor de Paquetes `W4`)

- **Pilas evaluadas:**
  1. `R + ucminfcpp` (GNU R 4.3.3 + `ucminfcpp` C++17/Rcpp)
  2. `R + ucminfrust` (GNU R 4.3.3 + `ucminfrust` `#![no_std]` Rust zero-deps + `.Call` `R_alloc` reverse-communication)
  3. `xr + ucminfcpp-xr` (`xr run` con chequeo estático `.d.xr` + `ucminfcpp.xr` instalado desde `XRAN`)
  4. `xr + ucminfrust-xr` (`xr run` con chequeo estático `.d.xr` + `ucminfrust.xr` instalado desde `XRAN`)
- **Controles:** proceso limpio (`Rscript --vanilla` / `xr run`), `compiler::enableJIT(3)`, `5` corridas de warmup descartadas, `30` bloques pareados con orden alternado (`gc(FALSE)` previo, reloj monotónico `proc.time()[["elapsed"]]`), y `hyperfine 2.0.0` (`2` warmups, `10` corridas) para CLI end-to-end y `W4`.
- **Compuerta de paridad numérica:** todas las combinaciones alcanzaron exactamente el mismo `convergence`, mismo `neval` y `|f*_rust - f*_cpp| == 0` a 10 decimales.

## 2. Resultados de Cómputo (`W1`–`W3`, 30 Réplicas Pareadas)

| Carga | Pila | Mediana (ms) | IQR (ms) | Media ± DE (ms) | `f*` | `neval` | `conv` |
|---|---|---:|---:|---:|---:|---:|---:|
| **W1** EcoDemo NLL (`N=15,000, D=28`, analítico) | `R + ucminfcpp` | `61.0` | `2.0` | `61.03 ± 1.59` | `0.5527886343` | `35` | `1` |
| **W1** EcoDemo NLL (`N=15,000, D=28`, analítico) | `R + ucminfrust` | `60.5` | `2.0` | `61.17 ± 1.97` | `0.5527886343` | `35` | `1` |
| **W1** EcoDemo NLL (`N=15,000, D=28`, analítico) | `xr + ucminfcpp-xr` | `60.0` | `2.0` | `60.13 ± 1.01` | `0.5527886343` | `35` | `1` |
| **W1** EcoDemo NLL (`N=15,000, D=28`, analítico) | `xr + ucminfrust-xr` | `60.0` | `1.0` | `60.77 ± 3.05` | `0.5527886343` | `35` | `1` |
| **W2** Rosenbrock-Trig 40D (`M=2,000`, `gr=NULL` FD) | `R + ucminfcpp` | `90.0` | `1.0` | `91.10 ± 4.28` | `33.3814220414` | `120` | `3` |
| **W2** Rosenbrock-Trig 40D (`M=2,000`, `gr=NULL` FD) | `R + ucminfrust` | `89.5` | `2.0` | `90.50 ± 2.90` | `33.3814220414` | `120` | `3` |
| **W2** Rosenbrock-Trig 40D (`M=2,000`, `gr=NULL` FD) | `xr + ucminfcpp-xr` | `89.0` | `1.0` | `89.53 ± 1.22` | `33.3814220414` | `120` | `3` |
| **W2** Rosenbrock-Trig 40D (`M=2,000`, `gr=NULL` FD) | `xr + ucminfrust-xr` | `89.0` | `1.0` | `89.10 ± 1.00` | `33.3814220414` | `120` | `3` |
| **W3a** `XPtr` EcoDemo SDM (`N=25,000, D=28, 25x`) | `R + ucminfcpp` | `558.0` | `6.0` | `558.83 ± 4.96` | `0.6863087708` | `23` | `1` |
| **W3a** `XPtr` EcoDemo SDM (`N=25,000, D=28, 25x`) | `R + ucminfrust` | `746.5` | `9.0` | `747.80 ± 8.88` | `0.6863087708` | `23` | `1` |
| **W3a** `XPtr` EcoDemo SDM (`N=25,000, D=28, 25x`) | `xr + ucminfcpp-xr` | `573.5` | `7.0` | `573.97 ± 4.97` | `0.6863087708` | `23` | `1` |
| **W3a** `XPtr` EcoDemo SDM (`N=25,000, D=28, 25x`) | `xr + ucminfrust-xr` | `742.5` | `11.0` | `744.10 ± 7.08` | `0.6863087708` | `23` | `1` |
| **W3b** `XPtr` Rosenbrock 100D (`50x`, algebraico) | `R + ucminfcpp` | `498.0` | `3.0` | `499.30 ± 4.77` | `7.45e-17` | `642` | `1` |
| **W3b** `XPtr` Rosenbrock 100D (`50x`, algebraico) | `R + ucminfrust` | `484.0` | `8.0` | `482.90 ± 4.61` | `7.45e-17` | `642` | `1` |
| **W3b** `XPtr` Rosenbrock 100D (`50x`, algebraico) | `xr + ucminfcpp-xr` | `503.5` | `6.0` | `503.17 ± 4.06` | `7.45e-17` | `642` | `1` |
| **W3b** `XPtr` Rosenbrock 100D (`50x`, algebraico) | `xr + ucminfrust-xr` | **`477.0`** | `7.0` | `478.33 ± 5.22` | `7.45e-17` | `642` | `1` |

*Nota técnica sobre `W3a` vs `W3b`:* En `W3b` (cómputo puramente algebraico), Rust `--release` supera a C++17 `-O3` (`477.0 ms` vs `503.5 ms`). En `W3a`, la llamada por sitio a `libm::exp`/`log1p` a través de FFI en `#![no_std]` (sin `inlining` SIMD de `std::exp`) explica la diferencia frente a C++17 (`558–573 ms` vs `742–746 ms`).

## 3. CLI End-to-End (`hyperfine` sobre `W1` Standalone) y Análisis Estático `xr`

| Pila | Mediana CLI (ms) | Media CLI (ms) | Overhead `xr check` (`--timings`) |
|---|---:|---:|---|
| `R + ucminfcpp` (`Rscript --vanilla`) | `250.82` | `251.24` | — |
| `R + ucminfrust` (`Rscript --vanilla`) | **`212.02`** | `212.49` | — (sin carga de `Rcpp`, `-15.5%`) |
| `xr + ucminfcpp-xr` (`xr run`) | `260.39` | `262.20` | `parse=715µs hir=440µs typecheck=3943µs total=5.11ms` |
| `xr + ucminfrust-xr` (`xr run`) | **`220.25`** | `220.34` | `5.11ms` (chequeo estático completo `.d.xr`, `-15.4%` vs `ucminfcpp-xr`) |

## 4. `W4`: Gestor `uv`-for-`xr` + `XRAN` vs `install.packages`

| Operación (`http://127.0.0.1:18788`, 22 paquetes `.xr` en `XRAN`) | Mediana (ms) | Media ± DE (ms) | RSS Pico (MiB) |
|---|---:|---:|---:|
| `xr lock` (resolución HTTP `/api/v1/index.json` + `xr.lock`) | **`7.83`** | `7.75 ± 1.30` | `11.80` |
| `xr sync` (materialización CAS `0444` por hardlinks + `.d.xr`) | **`9.87`** | `9.88 ± 1.03` | `11.73` |
| `xr sync --compile-r-lib` (warm ABI hit) | **`10.35`** | `10.65 ± 1.84` | `11.68` |
| `R install.packages("ucminfrust.xr", type = "source")` (en frío) | `305.23` | `308.52 ± 7.69` | `77.12` |
