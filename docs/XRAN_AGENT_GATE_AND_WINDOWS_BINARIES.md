# XRAN: Puerta Agéntica Estricta con Firma Humana Final y Canal de Binarios Windows

Especificación arquitectónica derivada del foro multiagente de 3 rondas (`f44c6fc631a2`, `f83c45874aaf`, `838e34984cc5`).

---

## 1. Canal de Binarios Windows (`/bin/windows/contrib/{r_minor}/`) — Implementado en Fase 1

- `xran` expone ahora en `src/routes.rs` y `src/store.rs`:
  - `GET /bin/windows/contrib/{r_minor}/PACKAGES`
  - `GET /bin/windows/contrib/{r_minor}/PACKAGES.gz`
  - `GET /bin/windows/contrib/{r_minor}/{filename}` (validado por `dcf::validate_windows_zip_filename`, rechazando path traversal y extensiones distintas de `.zip`).
- Al iniciar `RegistryStore::open`, se inicializan los directorios `4.4` y `4.5` con `PACKAGES` y `PACKAGES.gz` válidos para que `available.packages(type = "win.binary")` en R para Windows funcione sin errores `404`.
- **Objetivo LATAM:** Permitir que `ucminfcpp.xr`, `ucminfrust.xr` y los paquetes científicos del catálogo se instalen en Windows sin requerir `Rtools44` ni `rustc` (~3 GB de compiladores).

---

## 2. Protocolo `Orchestrator-Signed XRAN Gate` (`S0 -> S5`)

Para superar la calidad de CRAN automatizando el 99% del escrutinio con agentes y reservando al humano únicamente la firma final:

1. **`S0_SUBMITTED -> S1_QUARANTINED` (`POST /api/v1/submissions`):**
   - Ingreso aislado en `quarantine/<uuid>/`, completamente invisible al índice público.
2. **`S2_AUTO_GATED` (Compuerta Determinista `D0`):**
   - Bloqueo de binarios infiltrados (`.dll`, `.so`, `.exe`, `.o`, `.a`) en tarballs fuente.
   - Detección física de `src/` forzando `NeedsCompilation: yes` cuando existan fuentes nativas.
   - `xr check --deny-warnings` + `XR0505` (validación estática `.Call` vs `src/init.c`).
   - Regeneración y verificación SHA-256 de `inst/stubs/<pkg>.d.xr`.
   - Auditoría PE/ELF `ADR-003` (`0% R.dll / libR` en toolchain; `panic = "abort"` y cero DLLs sueltas de Rtools44 en `.zip` contrib).
   - `R CMD check --as-cran` en Linux y `windows-latest`.
3. **`S3_MULTIAGENT_AUDITED` (Revisión Adversarial Cross-Engine):**
   - Mínimo 2 revisores independientes (`Autor != Verificador`, familias distintas) emiten `xran.review.v1.json` verificando seguridad FFI (`R_alloc`, `MAYBE_REFERENCED`), estabilidad numérica (`NaN`/`Inf`), licencias y exclusión de paquetes restringidos por política.
4. **`S4_AWAITING_HUMAN_ED25519 -> S5_PUBLISHED`:**
   - El humano audita la tarjeta de resultados y firma offline con **Ed25519** (`PromotionManifestV1`) sobre los bytes finales post-Authenticode, promoviendo el paquete de forma atómica al índice público.
