//! Lightweight HTML catalog page for XRAN (`GET /`).

use crate::store::RegistryIndex;

#[must_use]
pub fn render_catalog_html(index: &RegistryIndex) -> String {
    let mut rows = String::new();
    let mut pkg_count = 0usize;
    for (name, versions) in &index.packages {
        let Some(latest) = versions.last() else {
            continue;
        };
        pkg_count += 1;
        let sha_short = &latest.tarball_sha256[..12.min(latest.tarball_sha256.len())];
        let stub_badge = if latest.d_xr_sha256.is_some() {
            "<span class=\"badge ok\">.d.xr</span>"
        } else {
            "<span class=\"badge\">untyped</span>"
        };
        rows.push_str(&format!(
            "<tr><td><strong>{}</strong><br><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td><code>{}...</code></td><td><code>xr add {}</code></td></tr>\n",
            escape_html(name),
            escape_html(&latest.cli_alias),
            escape_html(&latest.version),
            escape_html(&latest.title),
            stub_badge,
            escape_html(sha_short),
            escape_html(&latest.cli_alias),
        ));
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>XRAN — Extended R Archive Network</title>
<style>
  body {{ font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 1100px; padding: 0 1rem; color: #e6edf3; background: #0d1117; }}
  h1 {{ margin-bottom: 0.25rem; }}
  .sub {{ color: #8b949e; margin-top: 0; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; font-size: 0.92rem; }}
  th, td {{ border-bottom: 1px solid #21262d; padding: 0.65rem 0.5rem; text-align: left; vertical-align: top; }}
  th {{ color: #8b949e; font-weight: 600; }}
  code {{ background: #161b22; padding: 0.15rem 0.35rem; border-radius: 4px; font-size: 0.85em; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.45rem; border-radius: 999px; font-size: 0.78rem; background: #30363d; }}
  .badge.ok {{ background: #1f6feb; color: #fff; }}
</style>
</head>
<body>
  <h1>XRAN — Extended R Archive Network</h1>
  <p class="sub">Dual CRAN (<code>/src/contrib/PACKAGES</code>) + uv-for-xr (<code>/api/v1/index.json</code>) registry · {pkg_count} packages</p>
  <div class="cards">
    <div class="card"><strong>xr CLI</strong><br><code>xr add ucminfrust-xr --registry &lt;URL&gt;</code></div>
    <div class="card"><strong>GNU R</strong><br><code>install.packages("ucminfrust.xr", repos = "&lt;URL&gt;")</code></div>
    <div class="card"><strong>Index API</strong><br><code>GET /api/v1/index.json</code></div>
  </div>
  <table>
    <thead>
      <tr><th>Package</th><th>Version</th><th>Title</th><th>Stub</th><th>SHA-256</th><th>Install</th></tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</body>
</html>"#
    )
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
