"""
Static Git PR-Diff Helper for ChainSentry.

Compares manifest files in the current workspace against a base git branch
(e.g., 'main') using strictly read-only git commands (Zero Code Execution).
"""

from __future__ import annotations

import logging
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.ingestion.workspace import RepositoryWorkspace
from backend.models.domain import Repository

logger = logging.getLogger("chainsentry.pipeline.diff")

# Recognized manifest and lockfile names (mirrors backend.ecosystems.models.ManifestType)
MANIFEST_FILENAMES: Set[str] = {
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "pipfile",
    "pipfile.lock",
    "pyproject.toml",
    "poetry.lock",
    "setup.py",
    "pom.xml",
    "go.mod",
    "go.sum",
    "cargo.toml",
    "cargo.lock",
}


def _is_manifest_or_workflow(rel_path: str) -> bool:
    """Return True if the relative path is a dependency manifest, lockfile, or CI workflow."""
    norm = rel_path.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1].lower()
    if name in MANIFEST_FILENAMES:
        return True
    if ".github/workflows/" in f"/{norm}" and (name.endswith(".yml") or name.endswith(".yaml")):
        return True
    return False


def _run_git(args: List[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run a read-only git command safely without shell=True."""
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def resolve_git_root(target_path: Path) -> Optional[Path]:
    """Return the git repository root containing target_path, or None if not a git repo."""
    res = _run_git(["rev-parse", "--show-toplevel"], cwd=target_path)
    if res.returncode != 0 or not res.stdout.strip():
        return None
    return Path(res.stdout.strip()).resolve()


def resolve_base_ref(git_root: Path, base_branch: str) -> Optional[str]:
    """Verify base_branch exists locally, falling back to origin/<base_branch>."""
    for candidate in (base_branch, f"origin/{base_branch}"):
        res = _run_git(["rev-parse", "--verify", "--quiet", candidate], cwd=git_root)
        if res.returncode == 0 and res.stdout.strip():
            return candidate
    return None


def get_changed_manifests(target_path: Path, base_branch: str = "main") -> List[str]:
    """Return relative paths of manifest/workflow files changed vs base_branch."""
    git_root = resolve_git_root(target_path)
    if git_root is None:
        return []
    base_ref = resolve_base_ref(git_root, base_branch)
    if base_ref is None:
        return []

    try:
        rel_prefix = target_path.resolve().relative_to(git_root).as_posix()
        if rel_prefix == ".":
            rel_prefix = ""
    except ValueError:
        rel_prefix = ""

    changed: Set[str] = set()
    for git_args in (
        ["diff", "--name-only", f"{base_ref}...HEAD"],
        ["diff", "--name-only", "HEAD"],
        ["ls-files", "--others", "--exclude-standard"],
    ):
        res = _run_git(git_args, cwd=git_root)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                p = line.strip().replace("\\", "/")
                if not p:
                    continue
                if rel_prefix:
                    if not p.startswith(f"{rel_prefix}/"):
                        continue
                    p = p[len(rel_prefix) + 1:]
                if _is_manifest_or_workflow(p):
                    changed.add(p)

    return sorted(changed)


def extract_base_manifests(
    target_path: Path,
    base_branch: str,
    dest_dir: Path,
) -> Optional[str]:
    """
    Extract manifest and workflow files from base_branch into dest_dir.
    Returns the resolved base ref name, or None if unavailable.
    """
    git_root = resolve_git_root(target_path)
    if git_root is None:
        return None

    base_ref = resolve_base_ref(git_root, base_branch)
    if base_ref is None:
        return None

    try:
        rel_prefix = target_path.resolve().relative_to(git_root).as_posix()
        if rel_prefix == ".":
            rel_prefix = ""
    except ValueError:
        rel_prefix = ""

    tree_res = _run_git(["ls-tree", "-r", "--name-only", base_ref], cwd=git_root)
    if tree_res.returncode != 0:
        return None

    for raw_line in tree_res.stdout.splitlines():
        git_rel = raw_line.strip().replace("\\", "/")
        if not git_rel:
            continue

        if rel_prefix:
            if not git_rel.startswith(f"{rel_prefix}/"):
                continue
            local_rel = git_rel[len(rel_prefix) + 1:]
        else:
            local_rel = git_rel

        if not _is_manifest_or_workflow(local_rel):
            continue

        show_res = _run_git(["show", f"{base_ref}:{git_rel}"], cwd=git_root)
        if show_res.returncode != 0:
            continue

        out_file = dest_dir / local_rel
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(show_res.stdout, encoding="utf-8")

    return base_ref


def finding_identity_key(finding: Dict[str, Any]) -> Tuple[str, str, str, str, str]:
    """Compute a stable comparison key for a finding across base and PR scans."""
    return (
        str(finding.get("type") or "").strip().lower(),
        str(finding.get("rule_id") or finding.get("finding_id") or finding.get("id") or "").strip().lower(),
        str(finding.get("package") or finding.get("package_name") or "").strip().lower(),
        str(finding.get("manifest_path") or "").replace("\\", "/").strip().lower(),
        str(finding.get("title") or finding.get("summary") or "").strip().lower(),
    )


def compute_pr_diff_results(
    target_path: Path,
    current_result: Dict[str, Any],
    base_branch: str = "main",
    scan_runner: Any = None,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """
    Compare current_result against a static scan of base_branch manifests.

    Returns (diff_result, base_result).
    diff_result preserves the full current score and computes score_delta,
    while filtering findings to only newly introduced issues.
    """
    if scan_runner is None:
        from backend.pipeline import run_scan
        scan_runner = run_scan

    changed_manifests = get_changed_manifests(target_path, base_branch=base_branch)

    with tempfile.TemporaryDirectory(prefix="chainsentry_base_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        resolved_ref = extract_base_manifests(target_path, base_branch, tmp_path)
        if resolved_ref is None:
            logger.warning("Base branch '%s' not found; skipping PR diff comparison.", base_branch)
            return current_result, None

        base_workspace = RepositoryWorkspace(workspace_dir=tmp_path, auto_cleanup=False)
        base_repo = Repository(
            url=str(target_path),
            name=target_path.name,
            file_count=len(base_workspace.list_files()),
            metadata={"source": "cli-pr-diff-base", "base_ref": resolved_ref},
        )
        base_scan_id = f"{current_result.get('scan_id', 'cli')}-base"
        base_result = scan_runner(base_scan_id, base_workspace, base_repo)

    base_findings = base_result.get("findings") or []
    base_keys = {finding_identity_key(f) for f in base_findings}

    current_findings = current_result.get("findings") or []
    new_findings = [f for f in current_findings if finding_identity_key(f) not in base_keys]

    sev_counts: Dict[str, int] = {}
    pri_counts: Dict[str, int] = {}
    for f in new_findings:
        sev = str(f.get("severity") or "UNKNOWN").upper()
        pri = str(f.get("priority") or "P3").upper()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        pri_counts[pri] = pri_counts.get(pri, 0) + 1

    current_score = float(current_result.get("score", 100.0))
    base_score = float(base_result.get("score", 100.0))
    score_delta = round(current_score - base_score, 1)

    diff_result = dict(current_result)
    diff_result["findings"] = new_findings
    diff_result["findings_count"] = len(new_findings)
    diff_result["findings_by_severity"] = sev_counts
    diff_result["findings_by_priority"] = pri_counts
    diff_result["pr_diff"] = True
    diff_result["base_branch"] = base_branch
    diff_result["base_score"] = base_score
    diff_result["score_delta"] = score_delta
    diff_result["total_findings_before_diff"] = len(current_findings)
    diff_result["changed_manifests"] = changed_manifests

    return diff_result, base_result
