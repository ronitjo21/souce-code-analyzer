"""A saved code change is not a verified fix until the scanner has run again."""
import hashlib
import json
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app as web
from src import config
from src.reporting import load_report

FINDING={"path":"runner.py","check_id":"python.shell","start":{"line":2},"extra":{"message":"Shell execution","severity":"ERROR","lines":"run(command, shell=True)"}}

@pytest.fixture
def project(tmp_path,monkeypatch):
    monkeypatch.setattr(config,"DATA_DIR",str(tmp_path))
    monkeypatch.setattr(config,"REPOS_DIR",str(tmp_path/"repos"))
    monkeypatch.setattr(config,"REPORTS_DIR",str(tmp_path/"reports"))
    folder=tmp_path/"repos"/"project1";folder.mkdir(parents=True)
    source=folder/"runner.py";source.write_text("run(command, shell=True)\n")
    (tmp_path/"reports").mkdir()
    report=tmp_path/"reports"/"project1.json";report.write_text(json.dumps({"results":[FINDING],"scan":{"status":"complete"}}))
    web.app.config.update(TESTING=True,SECRET_KEY="test-secret")
    client=web.app.test_client()
    with client.session_transaction() as session:session["user_id"]=1
    from src import change_workflow
    monkeypatch.setattr(change_workflow,"refresh_pending",lambda project_id:{"status":"ready","files":["runner.py"]})
    return client,tmp_path,source,report

def test_saving_a_change_does_not_remove_the_finding(project):
    client,root,source,_=project
    result=client.post("/projects/project1/vulnerabilities/apply_evaluated_fix",json={"finding":FINDING,"fixed_content":"run([command], shell=False)\n","source_hash":hashlib.sha256(source.read_bytes()).hexdigest(),"reviewed":True})
    assert result.status_code==200 and result.json["verification_required"] is True
    assert result.json["removed_from_report"] is False
    assert source.read_text()=="run([command], shell=False)\n"
    report=load_report("project1")
    assert len(report["results"])==1 and report["scan"]["status"]=="outdated"
    assert report["results"][0]["review_status"]=="fix_applied_pending_rescan"
    assert next((root/"backups"/"project1").glob("*.txt")).read_text()=="run(command, shell=True)\n"

def test_forged_finding_and_unchanged_content_are_rejected(project):
    client,_,source,_=project
    forged={**FINDING,"path":"other.py"}
    assert client.post("/projects/project1/vulnerabilities/apply_evaluated_fix",json={"finding":forged,"fixed_content":"new","reviewed":True}).status_code==400
    assert client.post("/projects/project1/vulnerabilities/apply_evaluated_fix",json={"finding":FINDING,"fixed_content":source.read_text(),"source_hash":hashlib.sha256(source.read_bytes()).hexdigest(),"reviewed":True}).status_code==400

def test_symlink_escape_cannot_write_outside_repository(project):
    client,root,source,report=project
    outside=root/"outside.py";outside.write_text("protected\n")
    source.unlink();source.symlink_to(outside)
    response=client.post("/projects/project1/vulnerabilities/apply_evaluated_fix",json={"finding":FINDING,"fixed_content":"overwrite\n","reviewed":True})
    assert response.status_code==400 and outside.read_text()=="protected\n"
