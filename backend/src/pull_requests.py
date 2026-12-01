"""Publish explicitly reviewed tracked-file changes on a new GitHub branch."""
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import uuid
from pathlib import Path
from urllib.parse import urlparse, quote
import git
import requests
from . import config
from .reporting import report_path, source_path


def snapshot(project_id):
    report_path(project_id)
    root = (Path(config.REPOS_DIR) / project_id).resolve()
    repo = git.Repo(root)
    remote = repo.remotes.origin.url
    if remote.startswith('git@github.com:'):
        slug = remote.split(':',1)[1]
    else:
        parsed = urlparse(remote)
        if parsed.scheme != 'https' or parsed.hostname != 'github.com':
            raise ValueError('Pull requests are supported for GitHub repositories only.')
        slug = parsed.path.lstrip('/')
    slug = slug.removesuffix('.git').rstrip('/')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', slug):
        raise ValueError('Invalid GitHub repository remote.')
    if repo.head.is_detached:
        raise ValueError('Reconnect this repository from a branch before creating a pull request.')
    files = []
    for change in repo.head.commit.diff(None):
        if change.change_type != 'M' or change.a_path != change.b_path:
            raise ValueError('This workflow supports modified tracked files. Review renames and deletions outside the analyzer.')
        path = change.b_path
        target = source_path(project_id, path)
        blob = repo.head.commit.tree / path
        if blob.mode not in (0o100644, 0o100755) or (root / path).is_symlink():
            raise ValueError('Only regular tracked source files can be published.')
        content = target.read_text(encoding='utf-8')
        original = blob.data_stream.read().decode('utf-8')
        if content != original:
            files.append({'path':path,'content':content,'mode':format(blob.mode,'o'),'diff':''.join(difflib.unified_diff(original.splitlines(True), content.splitlines(True), fromfile='a/'+path,tofile='b/'+path))})
    if sum(len(f['content'].encode()) for f in files) > 2_000_000:
        raise ValueError('The proposed changes are too large for this workflow.')
    files.sort(key=lambda f:f['path'])
    head = repo.head.commit.hexsha
    fingerprint = hashlib.sha256(json.dumps({'repository':slug,'base':repo.active_branch.name,'head':head,'files':files},sort_keys=True).encode()).hexdigest()
    return {'repository':slug,'base':repo.active_branch.name,'head':head,'snapshot':fingerprint,'files':files}


class GitHub:
    def __init__(self, token=''):
        expected = os.environ.get('GITHUB_LOGIN','ronitjo21')
        if not token:
            cli = shutil.which('gh')
            if not cli:
                raise ValueError('Connect GitHub with a personal access token to create a pull request.')
            environment = {k:v for k,v in os.environ.items() if k not in ('GH_TOKEN','GITHUB_TOKEN')}
            result = subprocess.run([cli,'auth','token','--hostname','github.com','--user',expected],capture_output=True,text=True,timeout=10,env=environment)
            token = result.stdout.strip() if result.returncode == 0 else ''
        if not token:
            raise ValueError('Connect GitHub with a personal access token to create a pull request.')
        self.session = requests.Session()
        self.session.headers.update({'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json'})
        self.login = self.call('GET','/user')['login']
        if self.login.lower() != expected.lower():
            raise ValueError('Connect the GitHub account '+expected+' for this workspace.')

    def call(self, method, path, **kwargs):
        response = self.session.request(method, 'https://api.github.com'+path, timeout=25, **kwargs)
        if not response.ok:
            if response.status_code in (401,403,404):
                raise ValueError('GitHub access was rejected. Check repository access and Contents/Pull requests write permissions.')
            raise ValueError('GitHub could not complete this operation (HTTP '+str(response.status_code)+').')
        return response.json()


def preview(project_id, token=''):
    data = snapshot(project_id)
    try:
        client = GitHub(token)
        data['github'] = {'connected':True,'login':client.login}
    except ValueError as error:
        data['github'] = {'connected':False,'message':str(error)}
    # The complete diff is reviewable; raw replacement content need not go back.
    from .validation import receipt, test_plan
    record=receipt(project_id)
    data['validation']=record if record and record.get('snapshot')==data['snapshot'] else None
    data['test_plan']=test_plan(Path(config.REPOS_DIR)/project_id)
    data['files'] = [{'path':f['path'],'diff':f['diff']} for f in data['files']]
    return data


def _create(project_id, body):
    if body.get('reviewed') is not True:
        raise ValueError('Review the changes before creating a pull request.')
    data = snapshot(project_id)
    if not data['files']:
        raise ValueError('There are no saved source changes. Apply a reviewed edit first.')
    if body.get('snapshot') != data['snapshot']:
        raise ValueError('Source changed after preview. Reload and review the latest changes.')
    title = str(body.get('title','')).strip()
    if not title or len(title)>200:
        raise ValueError('Enter a pull request title of 1–200 characters.')
    from .validation import receipt
    from .change_workflow import require_current_index
    require_current_index(project_id)
    validation=receipt(project_id)
    if not validation or validation.get('snapshot')!=data['snapshot'] or validation.get('status')!='passed':
        raise ValueError('Run syntax validation and detected project tests for the current changes before publishing.')
    client = GitHub(str(body.get('token','')).strip())
    prefix = '/repos/'+data['repository']
    remote = client.call('GET',prefix+'/git/ref/heads/'+quote(data['base'],safe=''))
    if remote['object']['sha'] != data['head']:
        raise ValueError('The GitHub base branch changed since indexing. Reconnect the latest repository before publishing.')
    base = client.call('GET',prefix+'/git/commits/'+data['head'])
    tree = client.call('POST',prefix+'/git/trees',json={'base_tree':base['tree']['sha'],'tree':[{'path':f['path'],'type':'blob','mode':f['mode'],'content':f['content']} for f in data['files']]})
    commit = client.call('POST',prefix+'/git/commits',json={'message':title,'tree':tree['sha'],'parents':[data['head']]})
    branch = 'source/security-review-'+uuid.uuid4().hex[:10]
    client.call('POST',prefix+'/git/refs',json={'ref':'refs/heads/'+branch,'sha':commit['sha']})
    description = 'Maintainer-reviewed source changes prepared in Source.\n\nScanner matches are unverified static findings. Review the diff and run relevant tests before merging.\n\nChanged files:\n'+'\n'.join('- `'+f['path']+'`' for f in data['files'])
    try:
        pr = client.call('POST',prefix+'/pulls',json={'title':title,'head':branch,'base':data['base'],'body':description,'draft':True})
    except ValueError as error:
        raise ValueError(str(error)+' The new branch '+branch+' was created; open a pull request for it on GitHub.') from error
    return {'url':pr['html_url'],'number':pr['number'],'branch':branch,'draft':True}


def create(project_id,body):
    from .change_workflow import project_lock
    with project_lock(project_id):return _create(project_id,body)
