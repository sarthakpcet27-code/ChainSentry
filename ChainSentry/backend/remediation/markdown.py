"""
Markdown PR Comment Report Generator for ChainSentry.

Formats scan results, security score deltas, P0-P3 findings tables,
and remediation suggestions into clean GitHub-flavored Markdown suitable
for automated pull request comments.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from backend.remediation.gate import evaluate_ci_gate

PRIORITY_ORDER: Dict[str, int] = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "UNKNOWN": 5,
}


def _escape_md_cell(value: Any) -> str:
    """Escape pipe characters and newlines for clean Markdown table cells."""
    text = str(value if value is not None else "")
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _format_score_delta(
    current_score: float,
    scan_data: Dict[str, Any],
    base_scan_data: Optional[Dict[str, Any]],
) -> str:
    """Format the security score delta string if a baseline is available."""
    delta: Optional[float] = None
    if base_scan_data is not None and base_scan_data.get("score") is not None:
        base_score = float(base_scan_data["score"])
        delta = round(current_score - base_score, 1)
    elif scan_data.get("score_delta") is not None:
        delta = round(float(scan_data["score_delta"]), 1)

    if delta is None:
        return "N/A (no baseline)"
    if delta > 0:
        return f"+{delta:.1f} (improved)"
    if delta < 0:
        return f"{delta:.1f} (regressed)"
    return "0.0 (unchanged)"


def _extract_remediation_text(finding: Dict[str, Any]) -> str:
    """Extract human-readable remediation guidance from a finding."""
    rem = finding.get("remediation")
    if isinstance(rem, dict):
        parts: List[str] = []
        if rem.get("message") or rem.get("advice"):
            parts.append(str(rem.get("message") or rem.get("advice")))
        if rem.get("fix_version"):
            parts.append(f"Upgrade to `{rem['fix_version']}`")
        if rem.get("patch"):
            parts.append(f"Patch: `{rem['patch']}`")
        return " — ".join(parts) if parts else ""
    if isinstance(rem, str):
        return rem.strip()

    fix_ver = finding.get("fix_version") or finding.get("fixed_version")
    if fix_ver:
        return f"Upgrade to `{fix_ver}`."
    return ""


def generate_markdown_report(
    scan_data: Dict[str, Any],
    base_scan_data: Optional[Dict[str, Any]] = None,
    pr_diff: bool = False,
    gate_result: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Generate a GitHub PR comment Markdown report from ChainSentry scan data.
    """
    score = float(scan_data.get("score", 100.0))
    risk_level = str(scan_data.get("risk_level", "SAFE")).upper()
    findings: List[Dict[str, Any]] = list(scan_data.get("findings") or [])
    dependencies: List[Dict[str, Any]] = list(scan_data.get("dependencies") or [])

    direct_deps = scan_data.get("direct_dependencies_count")
    if direct_deps is None:
        direct_deps = sum(1 for d in dependencies if d.get("direct", True))
    transitive_deps = scan_data.get("transitive_dependencies_count")
    if transitive_deps is None:
        transitive_deps = max(0, len(dependencies) - int(direct_deps))

    is_diff = bool(pr_diff or scan_data.get("pr_diff", False))
    base_branch = scan_data.get("base_branch")
    delta_str = _format_score_delta(score, scan_data, base_scan_data)

    gate = gate_result if gate_result is not None else evaluate_ci_gate(scan_data)
    gate_status = "PASSED" if gate.get("passed", True) else "FAILED"

    # Sort findings by Priority (P0 -> P3), then Severity
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            PRIORITY_ORDER.get(str(f.get("priority", "P3")).upper(), 99),
            SEVERITY_ORDER.get(str(f.get("severity", "UNKNOWN")).upper(), 99),
            str(f.get("package") or f.get("package_name") or ""),
        ),
    )

    pri_counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    for f in sorted_findings:
        p = str(f.get("priority", "P3")).upper()
        if p in pri_counts:
            pri_counts[p] += 1

    lines: List[str] = []
    title = "## ChainSentry PR Diff Security Report" if is_diff else "## ChainSentry Security Report"
    lines.append(title)
    lines.append("")

    if is_diff and base_branch:
        lines.append(f"> Comparing current workspace against base branch `{base_branch}` (showing newly introduced findings only).")
        lines.append("")

    lines.append("| Metric | Value |")
    lines.append("| :--- | :--- |")
    lines.append(f"| **Security Score** | `{score:.1f}/100` ({risk_level}) |")
    lines.append(f"| **Score Delta** | `{delta_str}` |")
    lines.append(
        f"| **Dependencies Analyzed** | {len(dependencies)} total ({direct_deps} direct, {transitive_deps} transitive) |"
    )
    findings_label = "New Findings" if is_diff else "Total Findings"
    lines.append(
        f"| **{findings_label}** | {len(sorted_findings)} "
        f"(P0: {pri_counts['P0']}, P1: {pri_counts['P1']}, P2: {pri_counts['P2']}, P3: {pri_counts['P3']}) |"
    )
    lines.append(f"| **CI/CD Quality Gate** | **{gate_status}** |")
    lines.append("")

    # Findings table
    lines.append("### Findings (P0–P3)")
    lines.append("")
    if sorted_findings:
        lines.append("| Priority | Severity | Package | Blast Radius | Finding |")
        lines.append("| :--- | :--- | :--- | :---: | :--- |")
        for f in sorted_findings:
            pri = _escape_md_cell(str(f.get("priority", "P3")).upper())
            sev = _escape_md_cell(str(f.get("severity", "UNKNOWN")).upper())
            pkg = _escape_md_cell(f.get("package") or f.get("package_name") or "unknown")
            blast = f"{float(f.get('blast_radius', 0.5)):.2f}"
            f_title = _escape_md_cell(
                f.get("title") or f.get("summary") or f.get("description") or f.get("type") or "Security Finding"
            )
            lines.append(f"| **{pri}** | {sev} | `{pkg}` | {blast} | {f_title} |")
        lines.append("")
    else:
        if is_diff:
            lines.append("No newly introduced vulnerabilities, typosquatting risks, or supply chain indicators detected.")
        else:
            lines.append("No supply chain vulnerabilities or attack indicators detected.")
        lines.append("")

    # Suggested Fixes
    fixes: List[str] = []
    for f in sorted_findings:
        rem_text = _extract_remediation_text(f)
        if rem_text:
            pri = str(f.get("priority", "P3")).upper()
            pkg = f.get("package") or f.get("package_name") or "unknown"
            f_title = f.get("title") or f.get("summary") or f.get("type") or "Security Finding"
            fixes.append(f"- **[{pri}] `{pkg}`** ({f_title}): {rem_text}")

    if fixes:
        lines.append("### Suggested Fixes")
        lines.append("")
        lines.extend(fixes)
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
