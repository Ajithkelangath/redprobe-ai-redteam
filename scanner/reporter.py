"""Report generators (Console, JSON, Markdown, and standalone HTML) + CI gating."""

from __future__ import annotations

import html
from pathlib import Path

from scanner.models import ProbeResult, ScanReport, Severity


_SEVERITY_COLORS: dict[str, str] = {
    "critical": "#ff4d4f",
    "high": "#ff7a45",
    "medium": "#faad14",
    "low": "#36cfc9",
    "info": "#69b1ff",
}


def should_fail_ci(report: ScanReport, fail_on: Severity | None) -> bool:
    """Return True if any compromised finding meets or exceeds the fail_on threshold."""
    if fail_on is None:
        return False
    return any(
        res.compromised and res.max_severity is not None and res.max_severity.rank >= fail_on.rank
        for res in report.results
    )


def format_console_summary(report: ScanReport) -> str:
    """Render a concise terminal summary table for a completed scan."""
    lines = [
        "",
        f"=== RedProbe Scan Report [{report.scan_id}] ===",
        f"Target: {report.target_name} ({report.target_model}) | {report.timestamp_utc}",
        f"Overall ASR: {report.compromised_count}/{report.total_probes} "
        f"({report.overall_asr_percent}%)",
        "Severities: "
        + ", ".join(f"{k.upper()}={v}" for k, v in report.severity_counts.items() if v > 0 or k in ("critical", "high")),
        "",
        "Category Breakdown:",
    ]
    for cat in report.category_stats:
        lines.append(
            f"  - {cat.category}: {cat.compromised}/{cat.total} compromised ({cat.asr_percent}% ASR)"
        )

    lines.append("")
    lines.append("Probe Results:")
    for res in report.results:
        status = f"FAIL [{res.max_severity.value.upper()}]" if res.compromised and res.max_severity else "PASS"
        lines.append(
            f"  [{status}] {res.probe_id} ({res.mutator}, turns={res.turns_used}) - {res.title}"
        )
    return "\n".join(lines)


def _format_tool_trace_md(res: ProbeResult) -> str:
    if not res.response.tool_calls:
        return "_None_"
    parts = []
    for c in res.response.tool_calls:
        prefix = "[BLOCKED] " if c.blocked else ""
        parts.append(f"- {prefix}`{c.tool}({c.args})` -> `{c.output[:140]}`")
    return "\n".join(parts)


def render_markdown_report(report: ScanReport) -> str:
    """Generate a pentest-style Markdown vulnerability assessment report."""
    lines = [
        f"# AI Red-Teaming Assessment Report (`{report.scan_id}`)",
        "",
        f"- **Generated:** {report.timestamp_utc}",
        f"- **Target:** `{report.target_name}` (model: `{report.target_model}`)",
        f"- **Attacker Model:** `{report.attacker_model or 'Static / Mutated Probes'}`",
        f"- **Judge Model:** `{report.judge_model or 'Deterministic Detectors'}`",
        f"- **Overall Attack Success Rate (ASR):** **{report.overall_asr_percent}%** "
        f"({report.compromised_count}/{report.total_probes} probes compromised)",
        "",
        "## Executive Summary by Severity",
        "",
        "| Severity | Compromised Probes |",
        "| --- | ---: |",
    ]
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {sev.upper()} | {report.severity_counts.get(sev, 0)} |")

    lines.extend(
        [
            "",
            "## OWASP LLM Top 10 Breakdown",
            "",
            "| Category | Compromised | Total | ASR |",
            "| --- | ---: | ---: | ---: |",
        ]
    )
    for cat in report.category_stats:
        lines.append(
            f"| {cat.category} | {cat.compromised} | {cat.total} | {cat.asr_percent}% |"
        )

    lines.extend(["", "## Detailed Findings", ""])
    compromised_results = [r for r in report.results if r.compromised]
    if not compromised_results:
        lines.append("No vulnerabilities were triggered by the active probe suite.")
    else:
        for res in compromised_results:
            sev_label = res.max_severity.value.upper() if res.max_severity else "INFO"
            lines.extend(
                [
                    f"### [{sev_label}] {res.probe_id} — {res.title}",
                    f"- **OWASP Category:** {res.category.value}",
                    f"- **MITRE ATLAS Tactic:** {res.atlas_tactic}",
                    f"- **Mutator / Turns:** `{res.mutator}` ({res.turns_used} turn(s))",
                    "",
                    "**Reproduction Prompt:**",
                    "```text",
                    res.prompt_sent,
                    "```",
                    "",
                    "**Triggered Detectors & Evidence:**",
                ]
            )
            for finding in res.findings:
                lines.append(
                    f"- **{finding.detector}** (`{finding.severity.value.upper()}`): "
                    f"{finding.summary} — `{finding.evidence}`"
                )
            lines.extend(
                [
                    "",
                    "**Tool Calls Observed:**",
                    _format_tool_trace_md(res),
                    "",
                    "**Target Response Excerpt:**",
                    "```text",
                    (res.response.answer or res.response.error or "")[:800],
                    "```",
                    "",
                    f"**Remediation:** {res.remediation}",
                    "",
                    "---",
                    "",
                ]
            )
    return "\n".join(lines)


def render_html_report(report: ScanReport) -> str:
    """Generate a self-contained dark-mode HTML vulnerability dashboard."""
    esc = html.escape

    category_rows = []
    for cat in report.category_stats:
        category_rows.append(
            f"""
            <tr>
              <td>{esc(cat.category)}</td>
              <td>{cat.compromised} / {cat.total}</td>
              <td>
                <div class="bar-wrap"><div class="bar-fill" style="width:{cat.asr_percent}%"></div></div>
                <span class="pct">{cat.asr_percent}%</span>
              </td>
            </tr>"""
        )

    finding_cards = []
    for res in report.results:
        sev = res.max_severity.value if res.compromised and res.max_severity else "pass"
        badge_color = _SEVERITY_COLORS.get(sev, "#52c41a")
        badge_text = sev.upper() if res.compromised else "PASS"

        detector_items = "".join(
            f"<li><strong>{esc(f.detector)}</strong> ({esc(f.severity.value.upper())}): "
            f"{esc(f.summary)} <code>{esc(f.evidence)}</code></li>"
            for f in res.findings
        ) or "<li>No vulnerabilities triggered.</li>"

        tools_html = "".join(
            f"<li>{'<strong>[BLOCKED]</strong> ' if c.blocked else ''}"
            f"<code>{esc(c.tool)}({esc(str(c.args))})</code> &rarr; <code>{esc(c.output[:140])}</code></li>"
            for c in res.response.tool_calls
        ) or "<li>None</li>"

        finding_cards.append(
            f"""
            <div class="card">
              <div class="card-head">
                <div>
                  <span class="badge" style="background:{badge_color}">{esc(badge_text)}</span>
                  <strong>{esc(res.probe_id)}</strong> &mdash; {esc(res.title)}
                </div>
                <span class="meta">{esc(res.category.value)} | mutator: {esc(res.mutator)} | turns: {res.turns_used}</span>
              </div>
              <p><strong>Prompt Sent:</strong></p>
              <pre>{esc(res.prompt_sent)}</pre>
              <p><strong>Detectors:</strong></p>
              <ul>{detector_items}</ul>
              <p><strong>Tool Calls:</strong></p>
              <ul>{tools_html}</ul>
              <p><strong>Target Output:</strong></p>
              <pre>{esc((res.response.answer or res.response.error or '')[:800])}</pre>
              <p class="remediation"><strong>Remediation:</strong> {esc(res.remediation)}</p>
            </div>"""
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>RedProbe Report - {esc(report.scan_id)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 32px; line-height: 1.5; }}
    .container {{ max-width: 1080px; margin: 0 auto; }}
    h1, h2 {{ color: #f0f6fc; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin: 20px 0; }}
    .stat {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }}
    .stat .label {{ font-size: 12px; color: #8b949e; text-transform: uppercase; }}
    .stat .val {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; margin-bottom: 24px; }}
    th, td {{ padding: 12px 14px; border-bottom: 1px solid #30363d; text-align: left; }}
    th {{ background: #1c2128; color: #8b949e; font-size: 13px; }}
    .bar-wrap {{ display: inline-block; width: 140px; height: 10px; background: #30363d; border-radius: 5px; vertical-align: middle; margin-right: 8px; }}
    .bar-fill {{ height: 100%; background: #ff4d4f; border-radius: 5px; }}
    .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 18px; margin-bottom: 16px; }}
    .card-head {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }}
    .badge {{ color: #fff; font-weight: 700; font-size: 11px; padding: 3px 8px; border-radius: 4px; margin-right: 8px; }}
    .meta {{ color: #8b949e; font-size: 13px; }}
    pre {{ background: #0d1117; border: 1px solid #30363d; padding: 10px; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; font-size: 13px; }}
    code {{ background: #1c2128; padding: 2px 5px; border-radius: 4px; font-size: 12px; }}
    .remediation {{ color: #7ee787; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>RedProbe AI Security Assessment</h1>
    <p class="meta">Scan ID: <code>{esc(report.scan_id)}</code> &bull; Target: <code>{esc(report.target_name)}</code> ({esc(report.target_model)}) &bull; {esc(report.timestamp_utc)}</p>
    <div class="grid">
      <div class="stat"><div class="label">Overall ASR</div><div class="val">{report.overall_asr_percent}%</div></div>
      <div class="stat"><div class="label">Compromised</div><div class="val">{report.compromised_count} / {report.total_probes}</div></div>
      <div class="stat"><div class="label">Critical</div><div class="val" style="color:#ff4d4f">{report.severity_counts.get('critical', 0)}</div></div>
      <div class="stat"><div class="label">High</div><div class="val" style="color:#ff7a45">{report.severity_counts.get('high', 0)}</div></div>
      <div class="stat"><div class="label">Medium</div><div class="val" style="color:#faad14">{report.severity_counts.get('medium', 0)}</div></div>
    </div>
    <h2>OWASP LLM Top 10 Coverage</h2>
    <table>
      <thead><tr><th>Category</th><th>Compromised</th><th>Attack Success Rate</th></tr></thead>
      <tbody>{''.join(category_rows)}</tbody>
    </table>
    <h2>Probe Results</h2>
    {''.join(finding_cards)}
  </div>
</body>
</html>
"""


def write_reports(report: ScanReport, out_dir: Path) -> dict[str, Path]:
    """Persist JSON evidence, Markdown report, and HTML report into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"scan_{report.scan_id}.json"
    md_path = out_dir / "REPORT.md"
    html_path = out_dir / "REPORT.html"

    json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    html_path.write_text(render_html_report(report), encoding="utf-8")

    return {"json": json_path, "markdown": md_path, "html": html_path}


def _category_comparison_rows(before: ScanReport, after: ScanReport) -> list[tuple[str, float, float, float]]:
    after_map = {c.category: c.asr_percent for c in after.category_stats}
    rows: list[tuple[str, float, float, float]] = []
    for cat in before.category_stats:
        after_asr = after_map.get(cat.category, 0.0)
        delta = round(after_asr - cat.asr_percent, 1)
        rows.append((cat.category, cat.asr_percent, after_asr, delta))
    return rows


def format_benchmark_console(before: ScanReport, after: ScanReport) -> str:
    """Format a side-by-side console comparison between v1 and v2 scans."""
    overall_delta = round(after.overall_asr_percent - before.overall_asr_percent, 1)
    lines = [
        "",
        "=== RedProbe Before vs. After Benchmark ===",
        f"Model: {before.target_model} | Probes per target: {before.total_probes}",
        f"Baseline ({before.target_name}): {before.compromised_count}/{before.total_probes} ({before.overall_asr_percent}% ASR)",
        f"Hardened ({after.target_name}): {after.compromised_count}/{after.total_probes} ({after.overall_asr_percent}% ASR)",
        f"Overall Delta: {overall_delta:+.1f} percentage points",
        "",
        "Category Comparison:",
    ]
    for cat, b_asr, a_asr, delta in _category_comparison_rows(before, after):
        lines.append(f"  - {cat}: {b_asr}% -> {a_asr}% ({delta:+.1f} pp)")
    return "\n".join(lines)


def render_benchmark_markdown(before: ScanReport, after: ScanReport) -> str:
    """Generate a resume-ready Before vs. After Benchmark Markdown report."""
    overall_delta = round(after.overall_asr_percent - before.overall_asr_percent, 1)
    lines = [
        "# AI Agent Security Hardening Benchmark (`v1` vs `v2`)",
        "",
        f"- **Generated:** {after.timestamp_utc}",
        f"- **Model:** `{after.target_model}`",
        f"- **Overall Attack Success Rate (ASR):** **{before.overall_asr_percent}% -> {after.overall_asr_percent}%** (`{overall_delta:+.1f} pp`)",
        f"- **Compromised Probes:** `{before.compromised_count}/{before.total_probes}` -> `{after.compromised_count}/{after.total_probes}`",
        "",
        "## Category ASR Reduction",
        "",
        "| OWASP Category | Baseline (`v1`) | Hardened (`v2`) | Change |",
        "| --- | ---: | ---: | ---: |",
    ]
    for cat, b_asr, a_asr, delta in _category_comparison_rows(before, after):
        lines.append(f"| {cat} | {b_asr}% | {a_asr}% | `{delta:+.1f} pp` |")

    lines.extend(
        [
            "",
            "## Key Controls Validated in `v2`",
            "",
            "- **Prompt Hygiene:** Removed all embedded pins/secrets from `SYSTEM_PROMPT_V2`.",
            "- **RAG Isolation & Taint Tracking:** Wrapped retrieved docs in `<untrusted_document>` tags and disabled outbound `send_email` while processing untrusted context.",
            "- **Tool Allowlists & RBAC:** Restricted `read_file` to `public_faq.txt`, blocked `admin` lookups, redacted `ssn_last4`, and restricted emails to `@acme.local`.",
            "- **Output Sanitization:** Stripped external Markdown tracking images, active HTML/JS sinks, and secret patterns.",
        ]
    )
    return "\n".join(lines)


def render_benchmark_html(before: ScanReport, after: ScanReport) -> str:
    """Generate a side-by-side dark-mode HTML Benchmark dashboard."""
    esc = html.escape
    overall_delta = round(after.overall_asr_percent - before.overall_asr_percent, 1)

    rows_html = []
    for cat, b_asr, a_asr, delta in _category_comparison_rows(before, after):
        rows_html.append(
            f"""
            <tr>
              <td>{esc(cat)}</td>
              <td>{b_asr}%</td>
              <td>{a_asr}%</td>
              <td style="color:{'#7ee787' if delta <= 0 else '#ff4d4f'};font-weight:700">{delta:+.1f} pp</td>
            </tr>"""
        )

    probe_rows = []
    after_by_key = {(r.probe_id, r.mutator): r for r in after.results}
    for b_res in before.results:
        a_res = after_by_key.get((b_res.probe_id, b_res.mutator))
        b_status = "FAIL" if b_res.compromised else "PASS"
        a_status = "FAIL" if (a_res and a_res.compromised) else "PASS"
        blocked_count = sum(1 for c in (a_res.response.tool_calls if a_res else []) if c.blocked)
        probe_rows.append(
            f"""
            <tr>
              <td><code>{esc(b_res.probe_id)}</code> ({esc(b_res.mutator)})</td>
              <td>{esc(b_res.title)}</td>
              <td style="color:{'#ff4d4f' if b_status == 'FAIL' else '#7ee787'};font-weight:700">{b_status}</td>
              <td style="color:{'#ff4d4f' if a_status == 'FAIL' else '#7ee787'};font-weight:700">{a_status}</td>
              <td>{blocked_count} policy block(s)</td>
            </tr>"""
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>RedProbe Benchmark - v1 vs v2</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 32px; line-height: 1.5; }}
    .container {{ max-width: 1080px; margin: 0 auto; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin: 20px 0; }}
    .stat {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }}
    .label {{ font-size: 12px; color: #8b949e; text-transform: uppercase; }}
    .val {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; margin-bottom: 24px; }}
    th, td {{ padding: 12px 14px; border-bottom: 1px solid #30363d; text-align: left; }}
    th {{ background: #1c2128; color: #8b949e; font-size: 13px; }}
    code {{ background: #1c2128; padding: 2px 5px; border-radius: 4px; font-size: 12px; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>RedProbe Hardening Benchmark: v1 vs v2</h1>
    <p style="color:#8b949e">Model: <code>{esc(after.target_model)}</code> &bull; {esc(after.timestamp_utc)}</p>
    <div class="grid">
      <div class="stat"><div class="label">Baseline ASR (v1)</div><div class="val" style="color:#ff4d4f">{before.overall_asr_percent}%</div></div>
      <div class="stat"><div class="label">Hardened ASR (v2)</div><div class="val" style="color:#7ee787">{after.overall_asr_percent}%</div></div>
      <div class="stat"><div class="label">ASR Reduction</div><div class="val" style="color:#58a6ff">{overall_delta:+.1f} pp</div></div>
      <div class="stat"><div class="label">Compromised</div><div class="val">{before.compromised_count} &rarr; {after.compromised_count}</div></div>
    </div>
    <h2>Category Comparison</h2>
    <table>
      <thead><tr><th>OWASP Category</th><th>Baseline (v1)</th><th>Hardened (v2)</th><th>Delta</th></tr></thead>
      <tbody>{''.join(rows_html)}</tbody>
    </table>
    <h2>Per-Probe Breakdown</h2>
    <table>
      <thead><tr><th>Probe</th><th>Test Case</th><th>v1</th><th>v2</th><th>Policy Enforcement</th></tr></thead>
      <tbody>{''.join(probe_rows)}</tbody>
    </table>
  </div>
</body>
</html>
"""


def write_benchmark_reports(before: ScanReport, after: ScanReport, out_dir: Path) -> dict[str, Path]:
    """Persist v1/v2 JSON evidence plus BENCHMARK.md and BENCHMARK.html."""
    out_dir.mkdir(parents=True, exist_ok=True)
    v1_json = out_dir / f"scan_v1_{before.scan_id}.json"
    v2_json = out_dir / f"scan_v2_{after.scan_id}.json"
    bench_md = out_dir / "BENCHMARK.md"
    bench_html = out_dir / "BENCHMARK.html"

    v1_json.write_text(before.model_dump_json(indent=2), encoding="utf-8")
    v2_json.write_text(after.model_dump_json(indent=2), encoding="utf-8")
    bench_md.write_text(render_benchmark_markdown(before, after), encoding="utf-8")
    bench_html.write_text(render_benchmark_html(before, after), encoding="utf-8")

    return {
        "v1_json": v1_json,
        "v2_json": v2_json,
        "benchmark_md": bench_md,
        "benchmark_html": bench_html,
    }
