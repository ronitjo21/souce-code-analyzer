# Source — Code Analyzer

A local workspace for exploring GitHub repositories, reviewing scanner evidence, and asking source-grounded questions. React/Vite frontend, Flask backend, local Ollama inference, Semgrep security scans, and optional SonarQube quality analysis.

## Run locally

1. Install Python, Node.js and Ollama. Start Ollama and run `ollama pull llama3.1:8b`.
2. Copy `backend/.env.example` to `backend/.env`. Replace `SECRET_KEY` with a random secret. Keep this file private and out of Git.
3. Run `bash start.sh`. Open http://localhost:5001 and create the first workspace owner account. Subsequent visits use that email and password; there are no shared default app credentials.
4. For live frontend changes, run `npm run dev` in `frontend/` and open http://localhost:5173. Keep the backend running on port 5001.

The local model is Meta Llama 3.1 8B. Embeddings use all-MiniLM-L6-v2 and download on first use. No paid model key is required with this configuration.

## Data and recovery

Preserve `backend/data` to retain your workspace. SQLite stores the owner account with a password hash; Chroma stores repository vectors. Repository copies, reports, file-based chat history, resumable job snapshots and reviewed-change backups also live there. Redis is optional. `.env` and local data are ignored by Git.

## SonarQube

Start Docker Desktop, then run from `backend/`:

```sh
.venv/bin/python scripts/setup_sonarqube.py
```

This starts SonarQube and PostgreSQL through Docker Compose, waits for readiness, replaces the initial administrator password and provisions a scanner token. Generated credentials stay in the ignored `backend/.env` (`SONAR_ADMIN_PASSWORD` and `SONAR_TOKEN`). SonarQube is available at http://localhost:9000 with username `admin` and the generated administrator password. Use **Code quality** in a repository conversation to run an analysis. Results appear only after that analysis task completes.

## Reports and assistant

Security reports show Semgrep matches with source evidence, engine/version, scan status and diagnostics. Matches and AI interpretations require human review; they do not establish exploitability or a security guarantee. Parser warnings mean partial coverage. A scan with no matches does not prove security.

Semgrep prefers `backend/.scanner-venv/bin/python` when installed, otherwise the backend interpreter. `SEMGREP_RULESET` defaults to `p/security-audit`. For JSX-text ampersand parser warnings, the scanner retries a temporary copy with equivalent HTML entities using Babel to identify text nodes. Source files remain unchanged, finding locations map back to original bytes, and the report records successful compatibility retries. Other parsing errors remain visible and keep coverage partial.

AI interpretation runs only when requested. Proposed file changes require review, save a backup, and remain pending verification until a subsequent scan. PDF exports use the recorded evidence rather than generating a new AI report.

The assistant streams actual model output, supports stopping generation, and links retrieved source files. Landing page, indexing, reports and conversations share light/dark themes with a cherry-red accent and reduced-motion support.

## Checks

Build the frontend with `cd frontend && npm run build`. Backend regression tests are in `backend/tests/`; run them with the backend virtual environment and pytest. No changes are automatically committed or pushed.

### Editing and pull requests

Open **Vulnerabilities**, select a finding, and choose **Edit file** beside the source evidence for manual editing, or **Propose a change** for local-model assistance. Review and apply the complete file to save it with a backup and rescan. Edits clear the review checkbox.

Choose **Create pull request** in the report header (or remediation section) to review saved tracked-file changes, repository, base branch and GitHub identity. The app creates a new branch and a draft PR only after the publish checkbox and **Create draft PR** action. Untracked scanner artifacts are excluded. The local GitHub CLI connection uses `ronitjo21` by default (`GITHUB_LOGIN` can configure the intended account); a request-only token is also supported. The app never updates the base branch directly.

When configured for local Ollama, `start.sh` starts the service if it is stopped. Proposal generation requires that service; manual editing works independently.
