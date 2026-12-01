"""Canonical scanner evidence and explicit report provenance."""
import json
from pathlib import Path
from . import config


def report_path(project_id):
    if not project_id or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in project_id):
        raise ValueError("Invalid project identifier.")
    return Path(config.REPORTS_DIR) / f"{project_id}.json"


def load_report(project_id):
    path = report_path(project_id)
    if not path.exists():
        return {"results": [], "scan": {"status": "not_started", "engine": "Semgrep"}}
    data = json.loads(path.read_text(encoding="utf-8"))
    data.setdefault("scan", {"status": "unknown", "engine": "Semgrep", "message": "This older report has no scan completion record. Run a new scan to verify its coverage."})
    data.setdefault("results", [])
    base = Path(config.REPOS_DIR) / project_id
    for diagnostic in data.get("errors", []):
        for prefix in (str(base) + "/", str(base.resolve()) + "/"):
            diagnostic["message"] = str(diagnostic.get("message", "")).replace(prefix, "")
            diagnostic["path"] = str(diagnostic.get("path", "")).replace(prefix, "")
        kind = diagnostic.get("type", [])
        kind = kind[0] if isinstance(kind, list) and kind else str(kind)
        diagnostic["category"] = "Parser warning" if kind in {"PartialParsing", "ParseError"} else "Scanner diagnostic"
    data["assurance"] = {"kind": "static_analysis", "review_required": True, "message": "Scanner matches are potential issues, not confirmed exploits. AI explanations require review. An empty result does not prove a repository is secure."}
    return data


def signature(finding):
    return (finding.get("path"), finding.get("check_id"), int((finding.get("start") or {}).get("line") or 0))


def canonical_finding(project_id, supplied, allow_fixed=False):
    wanted = signature(supplied)
    report=load_report(project_id)
    candidates=report["results"] + (report.get("fixed",[]) if allow_fixed else [])
    for finding in candidates:
        if signature(finding) == wanted:
            return finding
    raise ValueError("This finding is no longer in the current scanner report. Refresh the report.")


def source_path(project_id, file_path):
    report_path(project_id)  # Validate the identifier before composing paths.
    base = (Path(config.REPOS_DIR) / project_id).resolve()
    target = (base / file_path).resolve()
    if not file_path or not target.is_relative_to(base) or target == base:
        raise ValueError("Invalid source file path.")
    if not target.is_file():
        raise ValueError("The source file was not found on disk.")
    return target
