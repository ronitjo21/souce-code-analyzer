"""Start and check the complete local stack without replacing running services."""
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path
import requests

BACKEND=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BACKEND))
from src import config


def wait_for(label,check,seconds=90):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if check():print(label+' ready',flush=True);return
        time.sleep(2)
    raise RuntimeError(label+' did not become ready. Inspect backend/data/logs.')


def responds(url):
    try:return requests.get(url,timeout=2).ok
    except requests.RequestException:return False


def launch(command,cwd,log):
    folder=BACKEND/'data'/'logs';folder.mkdir(parents=True,exist_ok=True)
    with (folder/log).open('a') as output:
        subprocess.Popen(command,cwd=cwd,stdout=output,stderr=subprocess.STDOUT,start_new_session=True,env=dict(os.environ))


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--dev',action='store_true');parser.add_argument('--skip-sonar',action='store_true');args=parser.parse_args()
    from urllib.parse import urlparse
    local=urlparse(config.CLOUD_API_URL)
    if local.hostname in ('localhost','127.0.0.1') and local.port==11434:
        if not responds('http://127.0.0.1:11434/api/tags'):
            print('Starting Ollama…',flush=True);launch(['ollama','serve'],BACKEND,'ollama.log')
        wait_for('Ollama',lambda:responds('http://127.0.0.1:11434/api/tags'))
        models=requests.get('http://127.0.0.1:11434/api/tags',timeout=3).json().get('models',[])
        if config.CLOUD_MODEL not in {model['name'] for model in models}:
            raise RuntimeError('Download the configured model first: ollama pull '+config.CLOUD_MODEL)
    if not args.skip_sonar:
        from src.sonarqube import _docker,_docker_environment
        def docker_ready():
            try:return subprocess.run([_docker(),'info','--format','{{.ServerVersion}}'],env=_docker_environment(),capture_output=True,timeout=4).returncode==0
            except (OSError,subprocess.SubprocessError):return False
        if not docker_ready() and sys.platform=='darwin':
            print('Starting Docker Desktop…',flush=True);subprocess.run(['open','-a','Docker'],check=True)
        wait_for('Docker',docker_ready)
        from setup_sonarqube import main as start_sonar
        start_sonar()
    if not responds(f'http://127.0.0.1:{config.PORT}/api/check_auth'):
        print('Starting app backend…',flush=True);launch([sys.executable,'app.py'],BACKEND,'backend.log')
    wait_for('Backend',lambda:responds(f'http://127.0.0.1:{config.PORT}/api/check_auth'))
    if args.dev:
        if not responds('http://127.0.0.1:5173'):
            print('Starting live frontend…',flush=True);launch(['npm','run','dev','--','--host','127.0.0.1','--port','5173','--strictPort'],BACKEND.parent/'frontend','frontend.log')
        wait_for('Frontend',lambda:responds('http://127.0.0.1:5173'))
    print('Open http://localhost:'+('5173' if args.dev else str(config.PORT)),flush=True)
    if not args.skip_sonar:print('SonarQube: http://localhost:9000',flush=True)

if __name__=='__main__':main()
