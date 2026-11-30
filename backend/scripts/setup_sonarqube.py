"""Start local SonarQube and connect it without printing credentials."""
import os
import secrets
import subprocess
import sys
import time
import uuid
from pathlib import Path
import requests
from dotenv import dotenv_values, set_key

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

def main():
    environment_file = BACKEND / ".env"
    if not environment_file.exists():
        environment_file.write_text((BACKEND / ".env.example").read_text())
    settings = dotenv_values(environment_file)
    defaults = {"SONAR_DB_PASSWORD":secrets.token_urlsafe(32),"SONAR_HOST_URL":"http://127.0.0.1:9000","SONAR_SCANNER_URL":"http://sonarqube:9000","SONAR_NETWORK":"source-analyzer_sonarnet"}
    if Path("/Applications/Docker.app/Contents/Resources/bin/docker").exists():
        defaults["DOCKER_BIN"] = "/Applications/Docker.app/Contents/Resources/bin/docker"
    socket = Path.home() / ".docker" / "run" / "docker.sock"
    if socket.exists():
        defaults["DOCKER_HOST"] = f"unix://{socket}"
    for name,value in defaults.items():
        if not settings.get(name) or str(settings[name]).startswith("replace-"):
            set_key(environment_file,name,value)
    environment_file.chmod(0o600)
    from src.sonarqube import _docker, _docker_environment
    subprocess.run([_docker(),"compose","--env-file",str(environment_file),"-p","source-analyzer","-f",str(BACKEND.parent/"docker-compose.sonarqube.yml"),"up","-d"],env=_docker_environment(),check=True)
    settings = dotenv_values(environment_file)
    base_url = settings.get("SONAR_HOST_URL", "http://127.0.0.1:9000")
    print("Waiting for SonarQube to become ready…",flush=True)
    for _ in range(120):
        try:
            response=requests.get(f"{base_url}/api/system/status",timeout=5)
            if response.ok and response.json().get("status")=="UP":
                break
        except requests.RequestException:
            pass
        time.sleep(3)
    else:
        raise RuntimeError("SonarQube did not become ready. Inspect its Docker logs.")
    def valid(credentials):
        response=requests.get(f"{base_url}/api/authentication/validate",auth=credentials,timeout=10)
        return response.ok and response.json().get("valid") is True
    token=settings.get("SONAR_TOKEN")
    if token and valid((token,"")):
        print("SonarQube is ready and its existing scanner connection is valid.",flush=True)
        return
    password=settings.get("SONAR_ADMIN_PASSWORD")
    if not password or not valid(("admin",password)):
        if not valid(("admin","admin")):
            raise RuntimeError("SonarQube already has an administrator password. Set SONAR_ADMIN_PASSWORD in the ignored backend/.env before reconnecting.")
        password="Source!" + secrets.token_urlsafe(32) + "9aZ"
        # Persist before changing it, so a connection interruption cannot lose it.
        set_key(environment_file,"SONAR_ADMIN_PASSWORD",password)
        response=requests.post(f"{base_url}/api/users/change_password",data={"login":"admin","previousPassword":"admin","password":password},auth=("admin","admin"),timeout=15)
        response.raise_for_status()
    response=requests.post(f"{base_url}/api/user_tokens/generate",data={"name":f"SourceLocal-{uuid.uuid4().hex[:10]}","type":"USER_TOKEN"},auth=("admin",password),timeout=15)
    response.raise_for_status()
    token=response.json().get("token")
    if not token or not valid((token,"")):
        raise RuntimeError("SonarQube did not return a usable scanner token.")
    set_key(environment_file,"SONAR_TOKEN",token)
    environment_file.chmod(0o600)
    print("SonarQube is UP. Local scanner authentication is configured. Credentials were saved only in backend/.env.",flush=True)

if __name__ == "__main__":
    main()
