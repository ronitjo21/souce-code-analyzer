"""Static source checks plus explicitly requested repository test execution."""
import ast
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from . import config
from .reporting import report_path

SKIP={'.git','node_modules','.venv','.scanner-venv','data','dist','.next','__pycache__','.scannerwork'}

def check_source(path,content):
    suffix=Path(path).suffix.lower()
    try:
        if suffix=='.py':ast.parse(content,filename=path);tool='Python AST'
        elif suffix=='.json':json.loads(content);tool='JSON parser'
        elif suffix in ('.js','.jsx','.ts','.tsx','.mjs','.cjs'):
            tool='Babel parser';node=shutil.which('node')
            if not node:return {'path':path,'status':'unavailable','message':'Node.js is required for JavaScript/TypeScript syntax validation.'}
            helper=Path(__file__).resolve().parents[1]/'scripts'/'check_source.cjs'
            result=subprocess.run([node,str(helper)],input=content,text=True,capture_output=True,timeout=15)
            if result.returncode:return {'path':path,'status':'failed','message':result.stderr[-1500:]}
        elif suffix in ('.sh','.bash'):
            tool='Bash syntax';result=subprocess.run(['bash','-n'],input=content,text=True,capture_output=True,timeout=10)
            if result.returncode:return {'path':path,'status':'failed','message':result.stderr[-1500:]}
        else:return {'path':path,'status':'unavailable','message':'No syntax checker is configured for this file type.'}
        return {'path':path,'status':'passed','tool':tool}
    except (SyntaxError,ValueError) as error:return {'path':path,'status':'failed','message':str(error)}


def test_plan(root):
    root=Path(root);python_tests=[];packages=[]
    for folder,dirs,files in os.walk(root):
        dirs[:]=sorted(d for d in dirs if d not in SKIP)
        base=Path(folder)
        python_tests.extend(str((base/f).relative_to(root)) for f in files if f.startswith('test_') and f.endswith('.py'))
        if 'package.json' in files:
            try:
                script=json.loads((base/'package.json').read_text()).get('scripts',{}).get('test')
                if script:
                    args=['npm','run','test']
                    if 'vitest' in script and 'run' not in script.split():args+=['--','--run']
                    elif 'jest' in script:args+=['--','--runInBand','--watch=false']
                    packages.append({'cwd':str(base.relative_to(root)),'command':args,'label':'JavaScript tests'})
            except (OSError,ValueError):pass
    plans=([{'cwd':'.','command':[sys.executable,'-m','pytest','-q',*sorted(python_tests)],'label':'Python tests'}] if python_tests else [])+packages
    return plans


def receipt(project_id):
    report_path(project_id)
    path=Path(config.DATA_DIR)/'validation'/(project_id+'.json')
    return json.loads(path.read_text()) if path.exists() else None


def run_validation(project_id,expected_snapshot,run_tests=False):
    from .pull_requests import snapshot
    from .change_workflow import project_lock
    with project_lock(project_id):
        data=snapshot(project_id)
        if expected_snapshot!=data['snapshot']:raise ValueError('Changes differ from the preview. Reload before validating.')
        root=(Path(config.REPOS_DIR)/project_id).resolve()
        checks=[check_source(f['path'],f['content']) for f in data['files']]
        plans=test_plan(root);results=[]
        status='passed' if checks and all(c['status']=='passed' for c in checks) else 'failed'
        if plans and not run_tests:status='tests_required'
        if status=='passed' and run_tests:
            environment={k:v for k,v in os.environ.items() if not any(word in k.upper() for word in ('TOKEN','SECRET','PASSWORD','API_KEY'))}
            environment.update({'CI':'true','PYTHONPATH':str(root)})
            for plan in plans:
                cwd=(root/plan['cwd']).resolve()
                try:
                    result=subprocess.run(plan['command'],cwd=cwd,env=environment,capture_output=True,text=True,timeout=120)
                    passed=result.returncode==0
                    results.append({'label':plan['label'],'cwd':plan['cwd'],'status':'passed' if passed else 'failed','output':(result.stdout+'\n'+result.stderr)[-6000:]})
                    if not passed:status='failed'
                except (OSError,subprocess.TimeoutExpired) as error:
                    results.append({'label':plan['label'],'cwd':plan['cwd'],'status':'failed','output':str(error)});status='failed'
        if snapshot(project_id)['snapshot']!=data['snapshot']:status='outdated'
        record={'snapshot':data['snapshot'],'status':status,'checks':checks,'tests':results,'tests_detected':len(plans),'tests_status':'not_found' if not plans else 'completed' if results else 'not_run','finished_at':datetime.now(timezone.utc).isoformat()}
        path=Path(config.DATA_DIR)/'validation'/(project_id+'.json');path.parent.mkdir(parents=True,exist_ok=True)
        temporary=path.with_suffix('.tmp');temporary.write_text(json.dumps(record));temporary.replace(path)
        return record
