import os
import subprocess
import threading
import time
import requests
import uuid
from . import config
from .memory import save_quality_metrics, get_sonar_credentials, save_sonar_credentials, get_quality_metrics

def _setting(name, default=""):
    from pathlib import Path
    from dotenv import dotenv_values
    return os.environ.get(name) or dotenv_values(Path(__file__).resolve().parents[1] / ".env").get(name) or default


def _docker():
    import shutil
    from pathlib import Path
    configured = _setting("DOCKER_BIN")
    if configured and Path(configured).is_file():
        return configured
    installed = shutil.which("docker")
    if installed:
        return installed
    bundled = "/Applications/Docker.app/Contents/Resources/bin/docker"
    if Path(bundled).is_file():
        return bundled
    raise RuntimeError("Docker Desktop is not installed or its CLI is unavailable.")


def _docker_environment():
    from pathlib import Path
    environment = dict(os.environ)
    environment["PATH"] = str(Path(_docker()).parent) + os.pathsep + environment.get("PATH", "")
    host = _setting("DOCKER_HOST")
    if host:
        environment["DOCKER_HOST"] = host
    return environment


def _ensure_sonar_setup(project_id=None):
    base_url = _setting("SONAR_HOST_URL", "http://127.0.0.1:9000")
    response = requests.get(f"{base_url}/api/system/status", timeout=5)
    if not response.ok or response.json().get("status") != "UP":
        raise RuntimeError("SonarQube is still starting. Wait until its status is UP and try again.")
    token = _setting("SONAR_TOKEN")
    if not token:
        raise RuntimeError("SonarQube is running but its scanner token has not been configured.")
    validation = requests.get(f"{base_url}/api/authentication/validate", auth=(token,""), timeout=5)
    if not validation.ok or not validation.json().get("valid"):
        raise RuntimeError("The configured SonarQube token was rejected. Reconnect the local service.")
    return {"token": token}


_active_quality_scans = set()
_quality_lock = threading.Lock()


def start_quality_scan(project_id):
    from .reporting import report_path
    report_path(project_id)
    repo_path = os.path.abspath(os.path.join(config.REPOS_DIR, project_id))
    if not os.path.isdir(repo_path):
        raise ValueError("The local repository copy was not found.")
    _docker()
    _ensure_sonar_setup(project_id)
    with _quality_lock:
        if project_id in _active_quality_scans:
            raise ValueError("A quality scan is already running for this repository.")
        _active_quality_scans.add(project_id)
    save_quality_metrics(project_id,{"status":"running","stage":"Preparing the scanner"})
    def run():
        try:
            _run_sonar_scan(project_id,repo_path)
        finally:
            with _quality_lock:
                _active_quality_scans.discard(project_id)
    threading.Thread(target=run,daemon=True).start()


def _run_sonar_scan(project_id,repo_path):
    try:
        token = _ensure_sonar_setup(project_id)["token"]
        environment = _docker_environment()
        environment["SONAR_TOKEN"] = token
        network = _setting("SONAR_NETWORK", "source-analyzer_sonarnet")
        scanner_url = _setting("SONAR_SCANNER_URL", "http://sonarqube:9000")
        command = [_docker(),"run","--rm","--name",f"sonar-scanner-{project_id}","--network",network,"--env","SONAR_TOKEN","--env","SCANNER_WORKDIR_PATH=/usr/src/.scannerwork","--env",f"SONAR_HOST_URL={scanner_url}","-v",f"{repo_path}:/usr/src","sonarsource/sonar-scanner-cli",f"-Dsonar.projectKey={project_id}","-Dsonar.sources=.","-Dsonar.exclusions=**/node_modules/**,**/.git/**,**/.venv/**,**/.scanner-venv/**,**/dist/**,**/.next/**,**/.scannerwork/**","-Dsonar.working.directory=/usr/src/.scannerwork"]
        save_quality_metrics(project_id,{"status":"running","stage":"Analysing repository source"})
        result = subprocess.run(command,capture_output=True,text=True,env=environment,timeout=900)
        if get_quality_metrics(project_id).get("status") == "cancelled":
            return
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "Scanner process failed.")[-2500:]
            save_quality_metrics(project_id,{"status":"error","error":"SonarScanner did not complete. " + detail.replace(token,"[redacted]")})
            return
        save_quality_metrics(project_id,{"status":"running","stage":"SonarQube is processing the analysis"})
        _poll_and_fetch_metrics(project_id,token,repo_path)
    except Exception as error:
        save_quality_metrics(project_id,{"status":"error","error":str(error)})


def cancel_quality_scan(project_id):
    save_quality_metrics(project_id,{"status":"cancelled","error":"The quality scan was cancelled."})
    subprocess.run([_docker(),"stop",f"sonar-scanner-{project_id}"],capture_output=True,env=_docker_environment(),timeout=30)


def _read_snippet(repo_path: str, rel_path: str, start_line: int, end_line: int = None, context: int = 2, cache: dict = None) -> str:
    """Reads a small window of source lines around start_line..end_line for a preview snippet."""
    if not repo_path or not rel_path or not start_line:
        return ""
    try:
        abs_path = os.path.join(repo_path, rel_path)
        if cache is not None and abs_path in cache:
            lines = cache[abs_path]
        else:
            with open(abs_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
            if cache is not None:
                cache[abs_path] = lines
        end_line = end_line or start_line
        from_idx = max(0, start_line - 1 - context)
        to_idx = min(len(lines), end_line + context)
        return "\n".join(lines[from_idx:to_idx])
    except Exception:
        return ""


def _fetch_code_smells(base_url: str, auth: tuple, project_id: str, repo_path: str = None) -> list:
    """Fetches the list of individual code smell issues for a project, with a source snippet for each."""
    smells = []
    file_cache = {}
    try:
        page = 1
        while page <= 10:  # cap at 1000 issues
            r = requests.get(
                f"{base_url}/api/issues/search",
                params={"componentKeys": project_id, "types": "CODE_SMELL", "ps": 100, "p": page},
                auth=auth,
            )
            if r.status_code != 200:
                break
            data = r.json()
            issues = data.get("issues", [])
            for issue in issues:
                component = issue.get("component", "")
                file_path = component.split(":", 1)[-1] if ":" in component else component
                line = issue.get("line")
                smells.append({
                    "rule": issue.get("rule"),
                    "message": issue.get("message"),
                    "severity": issue.get("severity"),
                    "file": file_path,
                    "line": line,
                    "snippet": _read_snippet(repo_path, file_path, line, cache=file_cache),
                })
            total = data.get("paging", {}).get("total", 0)
            if not issues or page * 100 >= total:
                break
            page += 1
    except Exception as e:
        print("Failed to fetch code smells:", e)
    return smells


def _fetch_duplications(base_url: str, auth: tuple, project_id: str, repo_path: str = None) -> list:
    """Fetches duplicated code blocks, grouped by the file that contains them."""
    duplications = []
    file_cache = {}
    try:
        r = requests.get(
            f"{base_url}/api/measures/component_tree",
            params={"component": project_id, "metricKeys": "duplicated_lines", "qualifiers": "FIL", "ps": 500},
            auth=auth,
        )
        if r.status_code != 200:
            return duplications

        dup_file_keys = []
        for comp in r.json().get("components", []):
            measures = comp.get("measures", [])
            if measures and int(measures[0].get("value", 0) or 0) > 0:
                dup_file_keys.append((comp.get("key"), comp.get("path", comp.get("key"))))

        for file_key, file_path in dup_file_keys[:50]:  # cap to avoid excessive API calls
            dr = requests.get(f"{base_url}/api/duplications/show", params={"key": file_key}, auth=auth)
            if dr.status_code != 200:
                continue
            dup_data = dr.json()
            files_by_ref = dup_data.get("files", {})
            for group in dup_data.get("duplications", []):
                blocks = []
                for b in group.get("blocks", []):
                    ref_info = files_by_ref.get(b.get("_ref", "1"), {})
                    block_file = ref_info.get("name", file_path)
                    from_line = b.get("from")
                    size = b.get("size")
                    end_line = (from_line + size - 1) if from_line and size else None
                    blocks.append({
                        "file": block_file,
                        "from_line": from_line,
                        "size": size,
                        "snippet": _read_snippet(repo_path, block_file, from_line, end_line, context=0, cache=file_cache),
                    })
                if blocks:
                    duplications.append({"source_file": file_path, "blocks": blocks})
    except Exception as e:
        print("Failed to fetch duplications:", e)
    return duplications


def _poll_and_fetch_metrics(project_id, token, repo_path=None):
    from pathlib import Path
    base_url = _setting("SONAR_HOST_URL", "http://127.0.0.1:9000")
    auth = (token, "")
    task_file = Path(repo_path or "") / ".scannerwork" / "report-task.txt"
    if not task_file.exists():
        raise RuntimeError("The scanner did not record an analysis task. No quality result has been accepted.")
    task = dict(line.split("=",1) for line in task_file.read_text().splitlines() if "=" in line)
    task_id = task.get("ceTaskId")
    if not task_id:
        raise RuntimeError("The analysis task identifier was not supplied by the scanner.")
    for _ in range(90):
        if get_quality_metrics(project_id).get("status") == "cancelled":
            return
        response = requests.get(f"{base_url}/api/ce/task",params={"id":task_id},auth=auth,timeout=15)
        response.raise_for_status()
        status = response.json().get("task",{}).get("status")
        if status == "SUCCESS":
            break
        if status in {"FAILED","CANCELED"}:
            raise RuntimeError("SonarQube could not process this analysis task.")
        time.sleep(2)
    else:
        raise RuntimeError("SonarQube did not finish processing this task within the waiting period.")
    response = requests.get(f"{base_url}/api/measures/component",params={"component":project_id,"metricKeys":"sqale_rating,code_smells,duplicated_lines_density,complexity,coverage,ncloc,bugs,vulnerabilities"},auth=auth,timeout=20)
    response.raise_for_status()
    results = {"status":"complete","analysis_id":task_id}
    for measure in response.json().get("component",{}).get("measures",[]):
        if "value" in measure:
            results[measure["metric"]] = measure["value"]
    results["code_smells_list"] = _fetch_code_smells(base_url,auth,project_id,repo_path)
    results["duplications"] = _fetch_duplications(base_url,auth,project_id,repo_path)
    if get_quality_metrics(project_id).get("status") != "cancelled":
        save_quality_metrics(project_id,results)
