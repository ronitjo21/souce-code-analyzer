"""Flask app entry point.

Routes:
  GET    /projects              -> list all indexed/indexing projects
  POST   /ingest                -> { url } kick off cloning + indexing for a repo
  GET    /ingest/<id>/status    -> poll pipeline stage for a project
  POST   /chat                  -> { projectId, question } -> { answer, sources }
  DELETE /projects/<id>         -> remove a project and its ChromaDB collection

In production this also serves the built React frontend from ./static
(see frontend/vite.config.js, which builds directly into backend/static).
"""

from flask import Flask, jsonify, request, send_from_directory, send_file, session
from functools import wraps

from src import config
from src.ingestion import start_ingest, get_status, delete_project
from src.chain import answer_question
from src.vectorstore import list_projects

app = Flask(__name__, static_folder="static", static_url_path="")
app.secret_key = config.SECRET_KEY

app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=28800, MAX_CONTENT_LENGTH=4 * 1024 * 1024)

def auth_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("user_id") != 1:
            return jsonify({"error": "Sign in to your workspace to continue."}), 401
        return f(*args, **kwargs)
    return decorated

@app.before_request
def check_write_origin():
    from urllib.parse import urlsplit
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.headers.get("Origin"):
        origin = urlsplit(request.headers["Origin"])
        if origin.netloc != request.host or origin.scheme not in {"http", "https"}:
            return jsonify({"error": "Cross-origin writes are not allowed."}), 403

@app.post("/api/setup")
def setup_workspace():
    from src.auth import create_owner, owner
    if owner():
        return jsonify({"error": "This workspace already has an owner. Sign in instead."}), 409
    body = request.get_json(silent=True) or {}
    try:
        user = create_owner(body.get("name", ""), body.get("email", ""), body.get("password", ""))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    session.clear()
    session["user_id"] = user["id"]
    session.permanent = True
    return jsonify({"user": user, "authenticated": True}), 201

@app.post("/api/login")
def login():
    from src.auth import verify
    body = request.get_json(silent=True) or {}
    user, limited = verify(body.get("email", ""), body.get("password", ""), request.remote_addr or "local")
    if limited:
        return jsonify({"error": "Too many attempts. Try again in five minutes."}), 429
    if not user:
        return jsonify({"error": "The email or password is incorrect."}), 401
    session.clear()
    session["user_id"] = user["id"]
    session.permanent = True
    return jsonify({"user": user, "authenticated": True})

@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify({"ok": True})

@app.get("/api/check_auth")
def check_auth():
    from src.auth import owner
    user = owner()
    authenticated = bool(user and session.get("user_id") == user["id"])
    return jsonify({"authenticated": authenticated, "setup_required": user is None, "user": user if authenticated else None})

@app.errorhandler(RuntimeError)
def service_unavailable(error):
    return jsonify({"error": str(error)}), 503

@app.get("/api/services")
@auth_required
def service_status():
    import requests
    import shutil
    sonar = {"status": "unavailable", "message": "SonarQube is not running. Start the local SonarQube service to enable quality scans."}
    try:
        response = requests.get("http://127.0.0.1:9000/api/system/status", timeout=2)
        if response.ok and response.json().get("status") == "UP":
            from src.sonarqube import _setting
            sonar = {"status": "ready", "message": "The SonarQube server is available."} if _setting("SONAR_TOKEN") else {"status": "not_configured", "message": "SonarQube is running; its scanner connection is being configured."}
    except requests.RequestException:
        if not shutil.which("docker"):
            sonar["message"] = "Docker and SonarQube are not available yet. Quality scanning is separate from the Semgrep security report."
    return jsonify({"sonarqube": sonar, "model": {"name": config.CLOUD_MODEL}, "database": {"name": "ChromaDB", "storage": "local"}})

@app.get("/projects")
@auth_required
def projects():
    from src.ingestion import _projects, _lock
    db_list = list_projects()
    # Merge in-memory _projects (always up-to-date) over ChromaDB data
    # so that vulnerability counts updated by apply_fix are reflected
    # immediately without waiting for ChromaDB to be written.
    with _lock:
        mem = dict(_projects)  # snapshot
    if mem:
        db_ids = {p.get("id") for p in db_list}
        db_list.extend(p for pid, p in mem.items() if pid not in db_ids)
        merged = []
        for p in db_list:
            pid = p.get("id")
            if pid and pid in mem:
                # In-memory copy wins for mutable fields like vulnerabilities
                merged.append({**p, **{k: v for k, v in mem[pid].items() if k != "messages"}})
            else:
                merged.append(p)
        return jsonify(merged)
    return jsonify(db_list)


@app.post("/ingest")
@auth_required
def ingest():
    body = request.get_json(force=True)
    url = (body or {}).get("url", "").strip()
    token = (body or {}).get("token", "").strip()
    if not url:
        return jsonify({"error": "url is required"}), 400
    project = start_ingest(url, token=token)
    return jsonify(project), 201


@app.get("/ingest/<project_id>/status")
@auth_required
def ingest_status(project_id):
    status = get_status(project_id)
    if status is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(status)


@app.post("/ingest/<project_id>/retry")
@auth_required
def retry_ingest(project_id):
    from src.ingestion import resume_project
    try:
        return jsonify(resume_project(project_id, (request.get_json(silent=True) or {}).get("token", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

@app.post("/projects/<project_id>/quality-scan")
@auth_required
def trigger_quality_scan(project_id):
    from src.sonarqube import start_quality_scan
    try:
        start_quality_scan(project_id)
        return jsonify({"status": "queued"})
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except Exception as error:
        return jsonify({"error": str(error)}), 503


@app.post("/projects/<project_id>/quality-scan/cancel")
@auth_required
def cancel_quality_scan_endpoint(project_id):
    from src.sonarqube import cancel_quality_scan
    cancel_quality_scan(project_id)
    return jsonify({"status": "cancelled"})


@app.get("/projects/<project_id>/quality-scan/status")
@auth_required
def get_quality_scan_status(project_id):
    from src.memory import get_quality_metrics
    metrics = get_quality_metrics(project_id)
    if not metrics:
        return jsonify({"status": "not_started"})
    return jsonify(metrics)


@app.post("/chat")
@auth_required
def chat():
    import uuid
    body = request.get_json(force=True)
    project_id = (body or {}).get("projectId")
    question = (body or {}).get("question", "").strip()
    session_id = (body or {}).get("sessionId", "")
    
    if not session_id:
        session_id = uuid.uuid4().hex
        
    if not project_id or not question:
        return jsonify({"error": "projectId and question are required"}), 400
        
    result = answer_question(project_id, question, session_id)

    # Return the session_id to the client so they can include it in future requests
    result["sessionId"] = session_id

    return jsonify(result)


@app.post("/chat/stream")
@auth_required
def stream_chat():
    import json
    import queue
    import re
    import threading
    import uuid
    from flask import Response, stream_with_context
    body = request.get_json(silent=True) or {}
    project_id = str(body.get("projectId", ""))
    question = str(body.get("question", "")).strip()
    session_id = str(body.get("sessionId") or uuid.uuid4().hex)
    if not question or len(question) > 20000 or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", project_id) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", session_id):
        return jsonify({"error": "A valid repository, conversation, and question are required."}), 400
    events = queue.Queue()
    cancelled = threading.Event()
    def token(text):
        if cancelled.is_set():
            raise InterruptedError("Response stopped.")
        events.put({"type": "delta", "text": text})
    def work():
        try:
            result = answer_question(project_id, question, session_id, token_callback=token)
            events.put({"type": "done", **result, "sessionId": session_id})
        except InterruptedError:
            pass
        except Exception as error:
            events.put({"type": "error", "message": str(error)})
        finally:
            events.put(None)
    def generate():
        yield "data: " + json.dumps({"type": "session", "sessionId": session_id}) + "\n\n"
        threading.Thread(target=work, daemon=True).start()
        try:
            while True:
                try:
                    event = events.get(timeout=2)
                except queue.Empty:
                    yield ": keep-alive\n\n"
                    continue
                if event is None:
                    break
                yield "data: " + json.dumps(event) + "\n\n"
        finally:
            cancelled.set()
    return Response(stream_with_context(generate()), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/projects/<project_id>/chat_history")
@auth_required
def get_chat_history(project_id):
    """Restores a chat session's message history (e.g. after a page reload)."""
    from src.memory import get_session_history
    session_id = request.args.get("sessionId", "").strip()
    if not session_id:
        return jsonify({"error": "sessionId is required"}), 400
    return jsonify({"messages": get_session_history(session_id)})


@app.get("/projects/<project_id>/vulnerabilities")
@auth_required
def get_vulnerabilities(project_id):
    from src.reporting import load_report
    try:
        return jsonify(load_report(project_id))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


# ── Language detection from file extension ──────────────────────────────────────
_EXT_TO_LANG = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".go": "go", ".rb": "ruby", ".rs": "rust", ".php": "php",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cxx": "cpp", ".cc": "cpp",
    ".cs": "csharp", ".css": "css", ".html": "xml", ".htm": "xml",
    ".xml": "xml", ".sh": "bash", ".bash": "bash", ".zsh": "bash",
    ".yaml": "yaml", ".yml": "yaml", ".json": "json",
    ".env": "bash", ".toml": "bash", ".tf": "python", ".kt": "java",
    ".swift": "swift",
}

def _infer_language(path: str) -> str:
    import os as _os
    _, ext = _os.path.splitext(path.lower())
    return _EXT_TO_LANG.get(ext, "plaintext")


@app.get("/projects/<project_id>/file_content")
@auth_required
def get_file_content(project_id):
    """
    Returns the full (or windowed) content of a source file for the in-app
    code viewer, along with the vulnerable line range, language, and a
    staleness indicator.

    Query params:
      file_path   — relative path within the repo  (required)
      start_line  — 1-based start of the vulnerable range (required)
      end_line    — 1-based end   of the vulnerable range (optional)
    """
    import os
    import json
    import hashlib

    file_path  = request.args.get("file_path", "").strip()
    start_line = int(request.args.get("start_line", 1))
    end_line   = int(request.args.get("end_line", start_line))

    if not file_path:
        return jsonify({"error": "file_path is required"}), 400

    # ── Resolve absolute path ────────────────────────────────────────────────
    repo_dir  = os.path.join(config.REPOS_DIR, project_id)
    abs_path  = os.path.normpath(os.path.join(repo_dir, file_path))

    # Path traversal guard
    if not abs_path.startswith(os.path.realpath(repo_dir)):
        return jsonify({"error": "Invalid file path"}), 400

    if not os.path.exists(abs_path):
        return jsonify({
            "error":  "file_not_found",
            "detail": f"File '{file_path}' not found. It may have been deleted since the scan.",
        }), 404

    # ── Try to read the file ─────────────────────────────────────────────────
    try:
        with open(abs_path, "rb") as f:
            raw = f.read()
    except OSError as e:
        return jsonify({"error": "cannot_read", "detail": str(e)}), 500

    # Reject binary files
    if b"\x00" in raw[:8192]:
        return jsonify({
            "error":  "binary_file",
            "detail": "This file appears to be binary and cannot be displayed.",
        }), 415

    # Decode — try UTF-8, fall back to latin-1 with replacement
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            content = raw.decode("latin-1")
        except Exception:
            return jsonify({
                "error":  "encoding_error",
                "detail": "File encoding could not be determined.",
            }), 415

    # ── Staleness detection ──────────────────────────────────────────────────
    # Compare current file hash against the hash stored in project meta at
    # ingest time (written by ingestion.py into the project meta).
    stale = False
    try:
        from src.vectorstore import get_project_meta
        meta = get_project_meta(project_id) or {}
        file_hashes = meta.get("file_hashes", {})
        if file_path in file_hashes:
            current_hash = hashlib.md5(raw).hexdigest()
            stale = (current_hash != file_hashes[file_path])
    except Exception:
        pass  # non-fatal — just don't show staleness indicator

    language   = _infer_language(file_path)
    total_lines = content.count("\n") + 1

    return jsonify({
        "content":    content,
        "file_path":  file_path,
        "language":   language,
        "start_line": start_line,
        "end_line":   end_line,
        "total_lines": total_lines,
        "stale":      stale,
        "source_hash": hashlib.sha256(raw).hexdigest(),
    })




@app.post("/projects/<project_id>/vulnerabilities/report")
@auth_required
def generate_vuln_report(project_id):
    from src.chain import generate_vulnerability_report
    from src.reporting import canonical_finding
    body = request.get_json(silent=True) or {}
    try:
        finding = canonical_finding(project_id, body.get("finding") or {})
        return jsonify({"report": generate_vulnerability_report(project_id, finding), "kind": "ai_interpretation", "review_required": True})
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

@app.post("/projects/<project_id>/vulnerabilities/autofix")
@auth_required
def auto_fix_vulnerability(project_id):
    return evaluate_fix(project_id)


@app.post("/projects/<project_id>/vulnerabilities/evaluate_fix")
@auth_required
def evaluate_fix(project_id):
    from src.chain import evaluate_auto_fix
    from src.reporting import canonical_finding
    body = request.get_json(force=True)
    finding = (body or {}).get("finding")
    if not finding:
        return jsonify({"error": "finding is required"}), 400
    try:
        finding = canonical_finding(project_id, finding, allow_fixed=True)
        result = evaluate_auto_fix(project_id, finding)
        if "error" in result:
            return jsonify(result), 200  # Return 200 so the frontend can display the error gracefully
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.post("/projects/<project_id>/vulnerabilities/apply_evaluated_fix")
@auth_required
def apply_evaluated_fix(project_id):
    import json, uuid, os, tempfile
    from pathlib import Path
    from datetime import datetime, timezone
    from src.reporting import canonical_finding, load_report, report_path, source_path, signature
    from src.change_workflow import project_lock, digest, mark_pending, refresh_pending
    from src.validation import check_source
    body = request.get_json(silent=True) or {}
    content = body.get("fixed_content")
    if not isinstance(content, str) or not content.strip():
        return jsonify({"error":"A complete replacement file is required."}), 400
    if body.get("reviewed") is not True:
        return jsonify({"error":"Review the complete proposed file before applying it."}), 400
    try:
        with project_lock(project_id):
            finding=canonical_finding(project_id,body.get("finding") or {},allow_fixed=True)
            target=source_path(project_id,finding.get("path",""))
            original=target.read_bytes()
            if not body.get("source_hash") or body["source_hash"]!=digest(original):
                return jsonify({"error":"The file changed since this proposal was opened. Reload the source and review a fresh proposal; nothing was overwritten."}),409
            if content.encode()==original:
                return jsonify({"error":"The proposed change does not change the source file."}),400
            validation=check_source(finding['path'],content)
            if validation['status']=='failed':
                return jsonify({"error":"Syntax validation failed: "+validation.get('message','Check the proposed code.'),"validation":validation}),422
            backup=Path(config.DATA_DIR)/'backups'/project_id/(uuid.uuid4().hex+'.txt')
            backup.parent.mkdir(parents=True,exist_ok=True);backup.write_bytes(original)
            if target.read_bytes()!=original:
                return jsonify({"error":"The file changed while preparing the edit. Reload and review again."}),409
            mark_pending(project_id,finding['path'])
            temporary=None
            try:
                with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=target.parent,prefix='.source-edit-',delete=False) as saved:
                    saved.write(content);temporary=Path(saved.name)
                temporary.chmod(target.stat().st_mode & 0o777)
                if target.read_bytes()!=original:
                    return jsonify({"error":"The file changed while preparing the edit. Reload and review again."}),409
                os.replace(temporary,target)
            finally:
                if temporary and temporary.exists():temporary.unlink()
            data=load_report(project_id)
            if not any(signature(entry)==signature(finding) for entry in data['results']):
                data['results'].append({k:v for k,v in finding.items() if k not in ('verification_status','fixed_at')})
                data['fixed']=[entry for entry in data.get('fixed',[]) if signature(entry)!=signature(finding)]
            for entry in data['results']:
                if signature(entry)==signature(finding):
                    entry['review_status']='fix_applied_pending_rescan'
                    entry['change_applied_at']=datetime.now(timezone.utc).isoformat()
            data['scan']['status']='outdated'
            data['scan']['message']='Source changed after this scan. Run verification to update the findings.'
            report_path(project_id).write_text(json.dumps(data,indent=2),encoding='utf-8')
            index=refresh_pending(project_id)
            return jsonify({"status":"success","file":finding['path'],"verification_required":True,"removed_from_report":False,"index":index,"validation":validation})
    except ValueError as error:
        return jsonify({"error":str(error)}),400


@app.get("/projects/<project_id>/index-status")
@auth_required
def source_index_status(project_id):
    from src.change_workflow import index_status
    return jsonify(index_status(project_id))


@app.post("/projects/<project_id>/refresh-index")
@auth_required
def refresh_source_index(project_id):
    from src.change_workflow import refresh_pending
    return jsonify(refresh_pending(project_id))


@app.post("/projects/<project_id>/validate-changes")
@auth_required
def validate_source_changes(project_id):
    from src.validation import run_validation
    body=request.get_json(silent=True) or {}
    try:
        return jsonify(run_validation(project_id,body.get('snapshot'),body.get('run_tests') is True))
    except ValueError as error:
        return jsonify({'error':str(error)}),409


@app.post("/projects/<project_id>/vulnerabilities/rescan")
@auth_required
def rescan_vulnerabilities_route(project_id):
    from src.ingestion import rescan_vulnerabilities
    try:
        from src.change_workflow import project_lock
        with project_lock(project_id):
            counts = rescan_vulnerabilities(project_id)
        return jsonify({"vulnerabilities": counts})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.delete("/projects/<project_id>")
@auth_required
def remove_project(project_id):
    delete_project(project_id)
    return jsonify({"ok": True})


@app.get("/projects/<project_id>/download/repo")
@auth_required
def download_repo(project_id):
    import shutil
    import os
    repo_path = os.path.join(config.REPORTS_DIR, "..", "repos", project_id)
    if not os.path.exists(repo_path):
        return jsonify({"error": "repo not found"}), 404
    
    zips_dir = os.path.join(config.DATA_DIR, "zips")
    os.makedirs(zips_dir, exist_ok=True)
    zip_path = os.path.join(zips_dir, project_id)
    shutil.make_archive(zip_path, 'zip', repo_path)
    return send_file(zip_path + ".zip", as_attachment=True, download_name=f"{project_id}_repo.zip")


@app.post("/projects/<project_id>/push")
@auth_required
def push_fixes(project_id):
    return jsonify({"error":"Use the reviewed pull request workflow to publish source changes."}), 409


@app.post("/projects/<project_id>/pull-request/preview")
@auth_required
def preview_pull_request(project_id):
    from src.pull_requests import preview
    body = request.get_json(silent=True) or {}
    try:
        return jsonify(preview(project_id, str(body.get("token", "")).strip()))
    except (ValueError, OSError) as error:
        return jsonify({"error":str(error)}), 400
    except Exception:
        return jsonify({"error":"Could not read the repository changes or connect to GitHub."}), 503


@app.post("/projects/<project_id>/pull-request")
@auth_required
def create_pull_request(project_id):
    from src.pull_requests import create
    try:
        return jsonify(create(project_id, request.get_json(silent=True) or {})), 201
    except (ValueError, OSError) as error:
        return jsonify({"error":str(error)}), 400
    except Exception:
        return jsonify({"error":"GitHub could not complete the pull request. Check the connection and try again."}), 503


@app.get("/projects/<project_id>/download/report")
@auth_required
def download_report(project_id):
    import os
    report_path = os.path.join(config.REPORTS_DIR, f"{project_id}.json")
    if not os.path.exists(report_path):
        return jsonify({"error": "report not found"}), 404
    from src.pdf_generator import generate_vulnerability_pdf
    pdf_path = os.path.join(config.REPORTS_DIR, f"{project_id}.pdf")
    
    try:
        generate_vulnerability_pdf(project_id, report_path, pdf_path)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
        
    return send_file(pdf_path, as_attachment=True, download_name=f"{project_id}_vulnerabilities.pdf")


# Serve the built frontend (frontend/vite.config.js builds into ./static).
@app.get("/")
@app.get("/<path:path>")
def serve_frontend(path=""):
    if path and (app.static_folder and (app.static_folder + "/" + path)):
        try:
            return send_from_directory(app.static_folder, path)
        except Exception:
            pass
    return send_from_directory(app.static_folder, "index.html")


if __name__ == "__main__":
    from src.ingestion import restore_projects
    restore_projects()
    app.run(host="0.0.0.0", port=config.PORT, debug=config.DEBUG)
