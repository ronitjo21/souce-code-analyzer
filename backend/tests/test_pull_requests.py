import sys
from pathlib import Path
import git
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from src import config, pull_requests as pr, chain

@pytest.fixture
def workspace(tmp_path,monkeypatch):
    root=tmp_path/'repos'/'project1';root.mkdir(parents=True)
    monkeypatch.setattr(config,'REPOS_DIR',str(tmp_path/'repos'))
    monkeypatch.setattr(config,'DATA_DIR',str(tmp_path))
    repo=git.Repo.init(root,initial_branch='main')
    repo.create_remote('origin','https://github.com/ronitjo21/example.git')
    (root/'runner.py').write_text('print("original")\n')
    repo.index.add(['runner.py']);actor=git.Actor('Test Owner','test@example.test');repo.index.commit('Initial',author=actor,committer=actor)
    (root/'runner.py').write_text('print("reviewed")\n')
    (root/'.scannerwork').mkdir();(root/'.scannerwork'/'scanner.log').write_text('must not publish')
    from src.validation import run_validation
    run_validation('project1',pr.snapshot('project1')['snapshot'])
    return root,repo

class FakeGitHub:
    calls=[]
    login='ronitjo21'
    head=''
    def __init__(self,*args):pass
    def call(self,method,path,**kwargs):
        self.calls.append((method,path,kwargs))
        if '/git/ref/heads/' in path:return {'object':{'sha':self.head}}
        if '/git/commits/' in path:return {'tree':{'sha':'base-tree'}}
        if path.endswith('/git/trees'):return {'sha':'new-tree'}
        if path.endswith('/git/commits'):return {'sha':'new-commit'}
        if path.endswith('/git/refs'):return {'ref':kwargs['json']['ref']}
        if path.endswith('/pulls'):return {'number':7,'html_url':'https://github.com/ronitjo21/example/pull/7'}
        raise AssertionError(path)


def test_reviewed_new_branch_excludes_untracked(workspace,monkeypatch):
    root,repo=workspace;FakeGitHub.calls=[];FakeGitHub.head=repo.head.commit.hexsha
    monkeypatch.setattr(pr,'GitHub',FakeGitHub)
    preview=pr.preview('project1');assert preview['github']['login']=='ronitjo21'
    assert [f['path'] for f in preview['files']]==['runner.py']
    result=pr.create('project1',{'snapshot':preview['snapshot'],'reviewed':True,'title':'Review security change'})
    assert result['draft'] is True
    writes=[(path,kw['json']) for method,path,kw in FakeGitHub.calls if method=='POST']
    tree=writes[0][1];assert tree['base_tree']=='base-tree'
    assert tree['tree']==[{'path':'runner.py','mode':'100644','type':'blob','content':'print("reviewed")\n'}]
    assert writes[-1][1]['draft'] is True and writes[-1][1]['base']=='main'
    assert writes[-2][1]['ref'].startswith('refs/heads/source/security-review-')
    assert repo.active_branch.name=='main' and repo.head.commit.hexsha==FakeGitHub.head
    assert repo.remotes.origin.url=='https://github.com/ronitjo21/example.git'


def test_requires_review_and_current_snapshot(workspace,monkeypatch):
    monkeypatch.setattr(pr,'GitHub',lambda *a:pytest.fail('Unexpected remote call'))
    with pytest.raises(ValueError,match='Review'):pr.create('project1',{})
    snapshot=pr.snapshot('project1')
    (workspace[0]/'runner.py').write_text('print("later edit")\n')
    with pytest.raises(ValueError,match='Source changed'):pr.create('project1',{'reviewed':True,'snapshot':snapshot['snapshot'],'title':'Test'})


def test_rejects_moved_base_before_any_write(workspace,monkeypatch):
    FakeGitHub.calls=[];FakeGitHub.head='changed-on-github';monkeypatch.setattr(pr,'GitHub',FakeGitHub)
    with pytest.raises(ValueError,match='base branch changed'):pr.create('project1',{'reviewed':True,'snapshot':pr.snapshot('project1')['snapshot'],'title':'Test'})
    assert all(method=='GET' for method,_,_ in FakeGitHub.calls)


def test_rejects_other_hosts_and_symlink(workspace):
    root,repo=workspace;repo.remotes.origin.set_url('https://example.test/owner/repo')
    with pytest.raises(ValueError,match='GitHub'):pr.snapshot('project1')
    repo.remotes.origin.set_url('https://github.com/ronitjo21/example.git')
    (root/'second.py').write_text('print("other")')
    (root/'runner.py').unlink();(root/'runner.py').symlink_to(root/'second.py')
    with pytest.raises(ValueError,match='modified tracked|regular'):pr.snapshot('project1')


def test_proposal_preserves_first_code_line(workspace,monkeypatch):
    monkeypatch.setattr(chain,'_call_cloud_llm',lambda *a,**kw:'### Risk Assessment\nReview the change.\n```python\nvalue = "safe"\nprint(value)\n```')
    result=chain.evaluate_auto_fix('project1',{'path':'runner.py','extra':{}})
    assert result['fixed_content'].startswith('value = "safe"\n')


def test_proposal_rejects_snippets_and_noop(workspace,monkeypatch):
    original=(workspace[0]/'runner.py').read_text()
    monkeypatch.setattr(chain,'_call_cloud_llm',lambda *a,**kw:'```python\n'+original.rstrip()+'\n```')
    assert 'without changes' in chain.evaluate_auto_fix('project1',{'path':'runner.py'})['error']
    monkeypatch.setattr(chain,'_call_cloud_llm',lambda *a,**kw:'No code provided')
    assert 'fenced file' in chain.evaluate_auto_fix('project1',{'path':'runner.py'})['error']


def test_pr_routes_require_login_and_expose_created_link(workspace,monkeypatch):
    import app as web
    web.app.config.update(TESTING=True,SECRET_KEY="pr-route-test")
    client=web.app.test_client()
    assert client.post("/projects/project1/pull-request/preview",json={}).status_code==401
    with client.session_transaction() as session:session["user_id"]=1
    monkeypatch.setattr(pr,"preview",lambda *args:{"repository":"ronitjo21/example","files":[]})
    assert client.post("/projects/project1/pull-request/preview",json={}).json["files"]==[]
    monkeypatch.setattr(pr,"create",lambda *args:{"url":"https://github.com/ronitjo21/example/pull/7","number":7})
    result=client.post("/projects/project1/pull-request",json={"reviewed":True})
    assert result.status_code==201 and result.json["number"]==7
    assert client.post("/projects/project1/push",json={}).status_code==409


def test_retargeted_remote_invalidates_preview(workspace,monkeypatch):
    before=pr.snapshot('project1')
    workspace[1].remotes.origin.set_url('https://github.com/ronitjo21/different-repository.git')
    monkeypatch.setattr(pr,'GitHub',lambda *a:pytest.fail('Unexpected remote write'))
    with pytest.raises(ValueError,match='Source changed'):
        pr.create('project1',{'reviewed':True,'snapshot':before['snapshot'],'title':'Test'})


def test_rejects_unintended_github_account(monkeypatch):
    monkeypatch.setenv('GITHUB_LOGIN','ronitjo21')
    class Session:
        headers={}
        def request(self,*args,**kwargs):
            class Response:
                ok=True
                def json(self):return {'login':'another-account'}
            return Response()
    monkeypatch.setattr(pr.requests,'Session',Session)
    with pytest.raises(ValueError,match='ronitjo21'):pr.GitHub('temporary-test-token')
