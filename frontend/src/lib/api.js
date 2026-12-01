// lib/api.js — real fetch() calls against the Flask backend.
// Backend routes (see backend/app.py):
//   POST /ingest              { url }                    -> { id, name, status, stageIndex }
//   GET  /ingest/:id/status                               -> { id, status, stageIndex, files, chunks }
//   POST /chat                { projectId, question }     -> { answer, sources: [...] }
//   GET  /projects                                        -> [ project, ... ]
//   DELETE /projects/:id                                  -> { ok: true }

export const MODEL_NAME = "Code assistant";

const BASE_URL = ""; // same-origin; Flask serves the built frontend + API

async function request(path, options = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    ...options,
  });
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/api/login") && !path.startsWith("/api/setup")) {
      window.dispatchEvent(new Event("unauthorized"));
    }
    const body = await res.json().catch(() => ({}));
    const error = new Error(body.error || `The request could not complete (HTTP ${res.status}).`);
    error.status = res.status;
    throw error;
  }
  if (res.status === 204) return null;
  return res.json();
}

export function listProjects() {
  return request("/projects");
}

export function startIngest(url, token = "") {
  return request("/ingest", {
    method: "POST",
    body: JSON.stringify({ url, token }),
  });
}

export function getIngestStatus(id) {
  return request(`/ingest/${id}/status`);
}

export function deleteProject(id) {
  return request(`/projects/${id}`, { method: "DELETE" });
}

export function getVulnerabilities(id) {
  return request(`/projects/${id}/vulnerabilities`);
}

export function generateVulnReport(id, finding) {
  return request(`/projects/${id}/vulnerabilities/report`, {
    method: "POST",
    body: JSON.stringify({ finding }),
  });
}

export function autoFixVulnerability(id, finding) {
  return request(`/projects/${id}/vulnerabilities/autofix`, {
    method: "POST",
    body: JSON.stringify({ finding }),
  });
}

export function evaluateFix(id, finding) {
  return request(`/projects/${id}/vulnerabilities/evaluate_fix`, {
    method: "POST",
    body: JSON.stringify({ finding }),
  });
}

export function applyEvaluatedFix(id, finding, fixed_content, source_hash) {
  return request(`/projects/${id}/vulnerabilities/apply_evaluated_fix`, {
    method: "POST",
    body: JSON.stringify({ finding, fixed_content, source_hash, reviewed:true }),
  });
}

export function rescanVulnerabilities(id) {
  return request(`/projects/${id}/vulnerabilities/rescan`, {
    method: "POST",
  });
}

export function askQuestion(projectId, question, sessionId) {
  return request("/chat", {
    method: "POST",
    body: JSON.stringify({ projectId, question, sessionId }),
  });
}

export function getChatHistory(projectId, sessionId) {
  return request(`/projects/${projectId}/chat_history?sessionId=${encodeURIComponent(sessionId)}`);
}

/**
 * Polls /ingest/:id/status until status is "ready" or "error".
 * Calls onUpdate(status) after every poll so the UI (pipeline rail) can
 * update live. Returns a cancel() function to stop polling early.
 */
export function pollIngestStatus(id, onUpdate, { intervalMs = 1000 } = {}) {
  let cancelled = false;

  const tick = async () => {
    if (cancelled) return;
    try {
      const status = await getIngestStatus(id);
      onUpdate({ ...status, pollingError: null });
      if (status.status === "ready" || status.status === "error") return;
    } catch (err) {
      if (err.status === 401 || err.status === 403) return;
      onUpdate({ pollingError: "Connection interrupted. Waiting to reconnect…" });
    }
    if (!cancelled) setTimeout(tick, intervalMs);
  };

  tick();
  return () => {
    cancelled = true;
  };
}

export function login(email, password) {
  return request("/api/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
}

export function logout() {
  return request("/api/logout", {
    method: "POST",
  });
}

export function checkAuth() {
  return request("/api/check_auth");
}

/**
 * Fetch full file content for a finding's in-app code viewer.
 * Returns { content, start_line, end_line, language, file_path, stale }
 */
export function getFileContent(projectId, finding) {
  const filePath  = finding.path ?? finding.file_path ?? "";
  const startLine = finding.start?.line ?? finding.start_line ?? 1;
  const endLine   = finding.end?.line   ?? finding.end_line   ?? startLine;
  const params    = new URLSearchParams({ file_path: filePath, start_line: startLine, end_line: endLine });
  return request(`/projects/${projectId}/file_content?${params}`);
}

export function startQualityScan(id) {
  return request(`/projects/${id}/quality-scan`, { method: "POST" });
}

export function cancelQualityScan(id) {
  return request(`/projects/${id}/quality-scan/cancel`, { method: "POST" });
}

export function getQualityScanStatus(id) {
  return request(`/projects/${id}/quality-scan/status`);
}

/**
 * Polls /projects/:id/quality-scan/status until status is "complete", "error", or "cancelled".
 */
export function pollQualityScanStatus(id, onUpdate, { intervalMs = 2000 } = {}) {
  let cancelled = false;

  const tick = async () => {
    if (cancelled) return;
    try {
      const status = await getQualityScanStatus(id);
      onUpdate(status);
      if (status.status === "complete" || status.status === "error" || status.status === "cancelled") return;
    } catch (err) {
      // 404 means not started yet
      if (String(err).includes("404")) {
        onUpdate({ status: "not_started" });
      } else {
        onUpdate({ status: "error", error: String(err) });
        return;
      }
    }
    if (!cancelled) setTimeout(tick, intervalMs);
  };

  tick();
  return () => {
    cancelled = true;
  };
}

export function setupWorkspace(name, email, password) {
  return request("/api/setup", { method: "POST", body: JSON.stringify({ name, email, password }) });
}
export function getServices() { return request("/api/services"); }

export async function streamQuestion(projectId, question, sessionId, onEvent, signal) {
  const response = await fetch('/chat/stream', { method: 'POST', credentials: 'same-origin', headers: {'Content-Type':'application/json'}, body: JSON.stringify({projectId, question, sessionId}), signal });
  if (!response.ok) {
    if (response.status === 401) window.dispatchEvent(new Event('unauthorized'));
    const data = await response.json().catch(() => ({}));
    throw new Error(data.error || 'The assistant could not start a response.');
  }
  if (!response.body) throw new Error('This browser could not open a streaming response.');
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let completed = false;
  const consume = packet => {
    const text = packet.split('\n').filter(line => line.startsWith('data:')).map(line => line.slice(5).trim()).join('\n');
    if (!text) return;
    const event = JSON.parse(text);
    if (event.type === 'error') throw new Error(event.message || 'The assistant could not respond.');
    if (event.type === 'done') completed = true;
    onEvent(event);
  };
  try {
    while (true) {
      const {done,value} = await reader.read();
      buffer += decoder.decode(value || new Uint8Array(), {stream:!done});
      const packets = buffer.split('\n\n');
      buffer = packets.pop() || '';
      for (const packet of packets) consume(packet);
      if (done) break;
    }
    if (buffer.trim()) consume(buffer);
    if (!completed) throw new Error('The connection closed before the response finished. You can retry the question.');
  } finally { reader.releaseLock(); }
}

export function retryIngest(id) { return request(`/ingest/${id}/retry`, {method:"POST",body:"{}"}); }

export function previewPullRequest(id, token = "") { return request(`/projects/${id}/pull-request/preview`, {method:"POST",body:JSON.stringify({token})}); }
export function createPullRequest(id, body) { return request(`/projects/${id}/pull-request`, {method:"POST",body:JSON.stringify(body)}); }

export function getIndexStatus(id) { return request(`/projects/${id}/index-status`); }
export function refreshIndex(id) { return request(`/projects/${id}/refresh-index`, {method:"POST",body:"{}"}); }
export function validateChanges(id, snapshot, run_tests) { return request(`/projects/${id}/validate-changes`, {method:"POST",body:JSON.stringify({snapshot,run_tests})}); }
