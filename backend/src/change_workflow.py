"""Optimistic source writes and persistent assistant-index refresh state."""
import hashlib
import json
import threading
from pathlib import Path
from . import config
from .reporting import report_path, source_path

_locks = {}
_registry_lock = threading.Lock()

def project_lock(project_id):
    report_path(project_id)
    with _registry_lock:
        return _locks.setdefault(project_id, threading.RLock())

def digest(content):
    return hashlib.sha256(content).hexdigest()

def _path(project_id):
    report_path(project_id)
    return Path(config.DATA_DIR) / 'index_refresh' / (project_id+'.json')

def index_status(project_id):
    path=_path(project_id)
    return json.loads(path.read_text()) if path.exists() else {'status':'ready','files':[]}

def _save(project_id, state):
    path=_path(project_id);path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_suffix('.tmp');temporary.write_text(json.dumps(state));temporary.replace(path)

def mark_pending(project_id, file_path):
    previous=index_status(project_id)
    files=set(previous.get('files',[]) if previous.get('status')!='ready' else [])
    files.add(file_path)
    _save(project_id,{'status':'pending','files':sorted(files)})

def require_current_index(project_id):
    state=index_status(project_id)
    if state['status']!='ready':
        raise RuntimeError('Source was saved, but the assistant index needs refreshing. Use Refresh assistant index in the security report before asking another question.')

def refresh_pending(project_id):
    with project_lock(project_id):
        state=index_status(project_id)
        if state['status']=='ready':return state
        try:
            from .ingestion import _split_files, _filter_source_files, _projects, _lock, _persist_project
            from .embeddings import embed_chunks
            from .vectorstore import replace_file_chunks, get_project_meta, upsert_project_meta
            from .graph import build_graph
            from .memory import save_graph
            root=(Path(config.REPOS_DIR)/project_id).resolve()
            hashes={}
            for relative in state['files']:
                target=source_path(project_id,relative)
                before=target.read_bytes()
                chunks=_split_files([str(target)],str(root))
                vectors=embed_chunks([c['text'] for c in chunks])
                if target.read_bytes()!=before:
                    raise RuntimeError('Source changed while refreshing. Refresh the index again.')
                total=replace_file_chunks(project_id,relative,chunks,vectors)
                hashes[relative]=hashlib.md5(before).hexdigest()
            files=_filter_source_files(str(root))
            relative_files=[str(Path(f).relative_to(root)) for f in files]
            save_graph(project_id,build_graph(project_id,str(root),relative_files))
            meta=get_project_meta(project_id) or {'id':project_id}
            meta['file_hashes']={**meta.get('file_hashes',{}),**hashes}
            meta['chunks']=total
            meta['index_status']='ready'
            upsert_project_meta(project_id,meta)
            with _lock:
                if project_id in _projects:
                    _projects[project_id].update({'file_hashes':meta['file_hashes'],'chunks':total,'index_status':'ready'})
            _persist_project(project_id)
            state={'status':'ready','files':state['files']}
        except Exception:
            state={**state,'status':'failed','message':'Source is saved. Assistant-index refresh failed; retry the refresh before asking questions.'}
        _save(project_id,state)
        return state
