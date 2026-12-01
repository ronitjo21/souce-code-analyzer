import hashlib
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import git
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import app as web
from src import config, change_workflow as flow, vectorstore, embeddings, ingestion, chain, validation, pull_requests

FINDING={'path':'runner.py','check_id':'shell-test','start':{'line':1},'extra':{'severity':'ERROR'}}
ORIGINAL='run(command, shell=True)\n'
FIXED='run([command], shell=False)\n'

@pytest.fixture
def project(tmp_path,monkeypatch):
    for key,part in [('DATA_DIR',''),('REPOS_DIR','repos'),('REPORTS_DIR','reports'),('CHROMA_DIR','chroma')]:monkeypatch.setattr(config,key,str(tmp_path/part))
    root=tmp_path/'repos'/'project1';root.mkdir(parents=True);(tmp_path/'reports').mkdir()
    (root/'runner.py').write_text(ORIGINAL)
    (tmp_path/'reports'/'project1.json').write_text(json.dumps({'results':[FINDING],'scan':{'status':'complete'}}))
    monkeypatch.setattr(ingestion,'_projects',{})
    monkeypatch.setattr(vectorstore,'_chroma_client',None)
    monkeypatch.setattr(embeddings,'embed_chunks',lambda texts:[[1.,0.,0.] for _ in texts])
    web.app.config.update(TESTING=True,SECRET_KEY='workflow-test-key')
    return root,tmp_path


def client():
    result=web.app.test_client()
    with result.session_transaction() as session:session['user_id']=1
    return result


def payload(content=FIXED):return {'finding':FINDING,'fixed_content':content,'source_hash':flow.digest(ORIGINAL.encode()),'reviewed':True}


def test_stale_proposal_never_overwrites_new_source(project):
    root,data=project;(root/'runner.py').write_text('print("new external edit")\n')
    result=client().post('/projects/project1/vulnerabilities/apply_evaluated_fix',json=payload())
    assert result.status_code==409
    assert (root/'runner.py').read_text()=='print("new external edit")\n'
    assert not (data/'backups').exists()


def test_review_hash_and_valid_syntax_required(project):
    root,data=project;c=client()
    assert c.post('/projects/project1/vulnerabilities/apply_evaluated_fix',json={**payload(),'reviewed':False}).status_code==400
    assert c.post('/projects/project1/vulnerabilities/apply_evaluated_fix',json={**payload(),'source_hash':None}).status_code==409
    assert c.post('/projects/project1/vulnerabilities/apply_evaluated_fix',json=payload('def invalid(:')).status_code==422
    assert (root/'runner.py').read_text()==ORIGINAL
    assert not (data/'backups').exists()


def test_ai_fix_returns_reviewable_hash_without_writing(project,monkeypatch):
    root,_=project
    monkeypatch.setattr(chain,'_call_cloud_llm',lambda *a,**kw:'### Risk Assessment\nReview argument behavior.\n```python\n'+FIXED.rstrip()+'\n```')
    result=client().post('/projects/project1/vulnerabilities/autofix',json={'finding':FINDING})
    assert result.status_code==200
    assert result.json['source_hash']==flow.digest(ORIGINAL.encode())
    assert result.json['review_required'] is True
    assert (root/'runner.py').read_text()==ORIGINAL


def test_real_chroma_replaces_only_edited_file(project):
    root,_=project;(root/'other.py').write_text('OTHER_FILE_STAYS = True\n')
    chunks=[{'file_path':'runner.py','chunk_index':0,'text':ORIGINAL},{'file_path':'other.py','chunk_index':0,'text':'OTHER_FILE_STAYS = True'}]
    vectorstore.write_chunks('project1',chunks,[[1.,0.,0.],[0.,1.,0.]])
    result=client().post('/projects/project1/vulnerabilities/apply_evaluated_fix',json=payload())
    assert result.status_code==200 and result.json['index']['status']=='ready'
    collection=vectorstore._client().get_collection('repo_project1')
    docs=collection.get(where={'file_path':'runner.py'})['documents']
    assert docs and all('shell=True' not in doc for doc in docs)
    assert any('shell=False' in doc for doc in docs)
    assert collection.get(where={'file_path':'other.py'})['documents']==['OTHER_FILE_STAYS = True']
    assert vectorstore.get_project_meta('project1')['file_hashes']['runner.py']==hashlib.md5(FIXED.encode()).hexdigest()


def test_refresh_failure_blocks_old_answers_and_retry_recovers(project,monkeypatch):
    root,_=project
    monkeypatch.setattr(embeddings,'embed_chunks',lambda texts:(_ for _ in ()).throw(RuntimeError('Embedding offline')))
    result=client().post('/projects/project1/vulnerabilities/apply_evaluated_fix',json=payload())
    assert result.status_code==200 and result.json['index']['status']=='failed'
    assert (root/'runner.py').read_text()==FIXED
    with pytest.raises(RuntimeError,match='needs refreshing'):chain.answer_question('project1','What does this do?','session')
    monkeypatch.setattr(embeddings,'embed_chunks',lambda texts:[[1.,0.,0.] for _ in texts])
    result=client().post('/projects/project1/refresh-index',json={})
    assert result.json['status']=='ready'
    flow.require_current_index('project1')


def test_two_concurrent_applies_only_one_can_win(project,monkeypatch):
    root,data=project
    monkeypatch.setattr(flow,'refresh_pending',lambda _:{'status':'ready'})
    def apply(_):return client().post('/projects/project1/vulnerabilities/apply_evaluated_fix',json=payload()).status_code
    with ThreadPoolExecutor(max_workers=2) as pool:statuses=list(pool.map(apply,range(2)))
    assert sorted(statuses)==[200,409]
    assert len(list((data/'backups'/'project1').glob('*.txt')))==1


def _git(root):
    repo=git.Repo.init(root,initial_branch='main');repo.create_remote('origin','https://github.com/ronitjo21/workflow.git')
    actor=git.Actor('Test','test@example.test');repo.index.add(['runner.py']);repo.index.commit('Initial',author=actor,committer=actor)
    (root/'runner.py').write_text('value = 42\n')
    return repo


def test_validation_runs_detected_tests_and_blocks_failing_pr(project,monkeypatch):
    root,_=project;_git(root)
    tests=root/'tests';tests.mkdir();(tests/'test_runner.py').write_text('from runner import value\ndef test_value():\n    assert value == 42\n')
    snapshot=pull_requests.snapshot('project1')['snapshot']
    record=validation.run_validation('project1',snapshot)
    assert record['status']=='tests_required'
    record=validation.run_validation('project1',snapshot,True)
    assert record['status']=='passed' and record['tests'][0]['status']=='passed'
    (tests/'test_runner.py').write_text('def test_value():\n    assert False\n')
    record=validation.run_validation('project1',snapshot,True)
    assert record['status']=='failed'
    monkeypatch.setattr(pull_requests,'GitHub',lambda *a:pytest.fail('Must not publish failing changes'))
    with pytest.raises(ValueError,match='Run syntax'):pull_requests.create('project1',{'reviewed':True,'snapshot':snapshot,'title':'Fix'})


def test_changed_target_invalidates_passed_validation(project,monkeypatch):
    root,_=project;_git(root)
    snapshot=pull_requests.snapshot('project1')['snapshot']
    assert validation.run_validation('project1',snapshot)['status']=='passed'
    (root/'runner.py').write_text('value = 43\n')
    monkeypatch.setattr(pull_requests,'GitHub',lambda *a:pytest.fail('Must not publish without fresh validation'))
    with pytest.raises(ValueError,match='Source changed'):pull_requests.create('project1',{'reviewed':True,'snapshot':snapshot,'title':'Fix'})


def test_typescript_syntax_checker_accepts_jsx_ampersands():
    assert validation.check_source('view.tsx','export const V = () => <div>A & B</div>;')['status']=='passed'
    assert validation.check_source('view.tsx','export const V = ( => <div/>;')['status']=='failed'
