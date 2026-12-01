import React, { useCallback, useEffect, useRef, useState } from "react";
import Icon from "./components/icons";
import LandingPage, { Brand, Dialog } from "./components/LandingPage";
import NewProjectPanel from "./components/NewProjectPanel";
import PipelineRail from "./components/PipelineRail";
import IndexingView from "./components/IndexingView";
import ChatPanel from "./components/ChatPanel";
import ReportView from "./components/VulnerabilityModal";
import CodeScene from "./components/CodeScene";
import { listProjects, startIngest, deleteProject, streamQuestion, getChatHistory, pollIngestStatus, checkAuth, logout, retryIngest } from "./lib/api";

function Dashboard({ projects, openProject, openConnect, openReport, user }) {
  const ready = projects.filter(p => p.status === "ready").length;
  const indexing = projects.filter(p => p.status === "indexing").length;
  const findings = projects.reduce((n, p) => n + Object.values(p.vulnerabilities || {}).reduce((a, v) => a + Number(v || 0), 0), 0);
  return <div className="dashboard page-enter"><div className="page-heading"><div><span className="eyebrow">YOUR WORKSPACE</span><h1>A clearer view,<br /><em>{user.name.split(" ")[0]}.</em></h1><p>Pick up a conversation, inspect a finding, or explore something new.</p></div><button className="button button-red" onClick={openConnect}><Icon.Plus /> Connect repository</button></div><div className="dashboard-metrics"><article><span>Repositories</span><strong>{projects.length}</strong><small>{ready} ready to explore</small></article><article><span>Scanner findings</span><strong>{findings}</strong><small>Static matches requiring review</small></article><article><span>In progress</span><strong>{indexing}</strong><small>{indexing ? "Indexes being prepared" : "No indexing tasks running"}</small></article></div>
    {!projects.length ? <section className="dashboard-welcome"><div><span className="eyebrow">START WITH SOMETHING YOU BUILD</span><h2>Your next insight<br />starts <em>here.</em></h2><p>Connect a GitHub repository to explore its architecture, review scanner findings, and ask questions grounded in your source.</p><button className="button button-black" onClick={openConnect}>Connect your first repository</button></div><CodeScene /></section> : <section className="repositories-section"><div className="section-title"><h2>Your repositories</h2><span>{projects.length} connected</span></div><div className="repository-grid">{projects.map(project => <article className="repository-card" key={project.id}><div className="repository-card-heading"><span className="icon-box"><Icon.Repo /></span><span className={`state-label ${project.status}`}>{project.status === "ready" ? "Ready" : project.status === "error" ? "Needs attention" : "Indexing"}</span></div><button className="repository-title" onClick={() => openProject(project.id)}>{project.name}</button><p className="repository-url">{project.url?.replace(/^https?:\/\//, "")}</p>{project.status === "indexing" ? <PipelineRail size="mini" stageIndex={project.stageIndex}/> : <div className="repository-facts"><span>{project.files || 0} files</span><span>{project.chunks || 0} code sections</span></div>}<div className="repository-card-actions"><button className="button button-subtle" onClick={() => openProject(project.id)}>{project.status === "ready" ? "Open conversation" : "View progress"}</button>{project.status === "ready" && <button className="icon-button" aria-label={`Open security report for ${project.name}`} onClick={() => openReport(project.id)}><Icon.Shield /></button>}</div></article>)}</div></section>}
    <section className="workspace-principle"><Icon.Shield /><div><strong>Evidence before certainty.</strong><p>Scanner matches need review. AI answers are interpretations of source excerpts, and an empty report is not a security guarantee.</p></div></section></div>;
}

export default function App() {
  const [theme, setTheme] = useState(() => localStorage.getItem("analyzer-theme") === "dark" ? "dark" : "light");
  const [auth, setAuth] = useState(null);
  const [authError, setAuthError] = useState("");
  const [projects, setProjects] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [view, setView] = useState("overview");
  const [connectOpen, setConnectOpen] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => localStorage.getItem("source-sidebar-collapsed") !== "0");
  useEffect(() => { localStorage.setItem("source-sidebar-collapsed", sidebarCollapsed ? "1" : "0"); }, [sidebarCollapsed]);
  const [error, setError] = useState("");
  const pollers = useRef({});
  const activeRequest = useRef(null);
  useEffect(() => () => activeRequest.current?.abort(), []);
  const selected = projects.find(p => p.id === selectedId);
  const toggleTheme = () => setTheme(t => t === "dark" ? "light" : "dark");
  useEffect(() => { localStorage.setItem("analyzer-theme", theme); }, [theme]);
  useEffect(() => { checkAuth().then(setAuth).catch(error => setAuthError(error.message)); }, []);
  useEffect(() => { const expired = () => { setAuth(a => ({ ...a, authenticated: false, user: null })); setError(""); }; window.addEventListener("unauthorized", expired); return () => window.removeEventListener("unauthorized", expired); }, []);
  const updateProject = useCallback((id, patch) => setProjects(previous => previous.map(p => p.id === id ? { ...p, ...(typeof patch === "function" ? patch(p) : patch) } : p)), []);
  const loadProjects = useCallback(async () => {
    try {
      const list = await listProjects();
      setProjects(previous => list.map(p => ({...p, messages: previous.find(old => old.id === p.id)?.messages || p.messages || []})));
      setError("");
      for (const project of list) {
        const sessionId = localStorage.getItem(`chat_session_${project.id}`);
        if (sessionId) {
          try { const data = await getChatHistory(project.id, sessionId); updateProject(project.id, current => ({ sessionId, messages: current.messages?.length ? current.messages : data.messages || [] })); } catch { /* Existing conversations can still open if history is unavailable. */ }
        }
      }
    } catch (error) { setError(error.message); }
  }, [updateProject]);
  useEffect(() => { if (auth?.authenticated) { const refresh = () => { if (!activeRequest.current) loadProjects(); }; refresh(); window.addEventListener("focus", refresh); const retry = setTimeout(refresh, 1500); return () => { window.removeEventListener("focus", refresh); clearTimeout(retry); }; } else { Object.values(pollers.current).forEach(cancel => cancel()); pollers.current = {}; setProjects([]); } }, [auth?.authenticated, loadProjects]);
  useEffect(() => {
    projects.filter(p => p.status === "indexing").forEach(p => {
      if (!pollers.current[p.id]) pollers.current[p.id] = pollIngestStatus(p.id, update => { updateProject(p.id, update); if (update.status !== "indexing") { delete pollers.current[p.id]; if (update.status === "ready") loadProjects(); } });
    });
  }, [projects, updateProject, loadProjects]);
  useEffect(() => () => Object.values(pollers.current).forEach(cancel => cancel()), []);
  const openProject = (id, next = "chat") => { setSelectedId(id); setView(next); setSidebarOpen(false); };
  const create = async (url, token) => {
    if (connecting) return;
    setConnecting(true); setError("");
    try { const project = await startIngest(url, token); setProjects(p => [{ ...project, messages: [] }, ...p]); openProject(project.id); setConnectOpen(false); } catch (error) { setError(error.message); } finally { setConnecting(false); }
  };
  const remove = async (id) => {
    if (!window.confirm("Remove this repository and its local index from this workspace?")) return;
    try { await deleteProject(id); pollers.current[id]?.(); delete pollers.current[id]; localStorage.removeItem(`chat_session_${id}`); setProjects(p => p.filter(project => project.id !== id)); setView("overview"); setSelectedId(null); } catch (error) { setError(error.message); }
  };
  const send = async (id, question) => {
    if (activeRequest.current) return;
    const controller = new AbortController();
    activeRequest.current = controller;
    const project = projects.find(p => p.id === id);
    updateProject(id, p => ({ messages: [...(p.messages || []), { role: "user", text: question }, { role: "assistant", text: "", pending: true }] }));
    try {
      await streamQuestion(id, question, project?.sessionId, event => {
        if (event.sessionId) { localStorage.setItem(`chat_session_${id}`, event.sessionId); updateProject(id, {sessionId:event.sessionId}); }
        if (event.type === "delta") updateProject(id, p => { const messages=[...p.messages]; messages[messages.length-1]={...messages[messages.length-1],text:(messages[messages.length-1].text || "")+event.text,streaming:true}; return {messages}; });
        if (event.type === "done") updateProject(id, p => ({ messages:[...p.messages.slice(0,-1),{role:"assistant",text:event.answer,sources:event.sources || [],evaluate_fix_payloads:event.evaluate_fix_payloads}] }));
      }, controller.signal);
    } catch (error) {
      updateProject(id, p => { const last=p.messages[p.messages.length-1]; return { messages:[...p.messages.slice(0,-1),{...last,pending:false,streaming:false,stopped:error.name === "AbortError",error:error.name !== "AbortError",text:error.name === "AbortError" ? last.text || "Response stopped." : last.text ? `${last.text}\n\nResponse interrupted: ${error.message}` : error.message}] }; });
    } finally { if (activeRequest.current === controller) activeRequest.current=null; }
  };
  const signOut = async () => { activeRequest.current?.abort(); try { await logout(); setAuth(a => ({ ...a, authenticated: false, user: null })); setSelectedId(null); setView("overview"); } catch (error) { setError(error.message); } };

  if (!auth) return <div className="app boot-screen" data-theme={theme}><img src="/analyzer.svg" alt="Source"/>{authError ? <><p role="alert">{authError}</p><button className="button button-black" onClick={() => window.location.reload()}>Try again</button></> : <p role="status">Opening your workspace…</p>}</div>;
  if (!auth.authenticated) return <div className="app marketing-app" data-theme={theme}><LandingPage setupRequired={auth.setup_required} onAuthenticated={user => { setAuth({ authenticated: true, setup_required: false, user }); setView("overview"); }} theme={theme} toggleTheme={toggleTheme}/></div>;

  return <div className={`app studio-app ${sidebarCollapsed ? "sidebar-collapsed" : ""}`} data-theme={theme}><header className="studio-header"><button className="icon-button mobile-menu" aria-label="Toggle workspace navigation" aria-expanded={sidebarOpen} onClick={() => setSidebarOpen(!sidebarOpen)}><Icon.Menu /></button><button className="icon-button desktop-sidebar-toggle" aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"} aria-expanded={!sidebarCollapsed} onClick={()=>setSidebarCollapsed(value=>!value)} title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}><Icon.Menu/></button><Brand onClick={() => setView("overview")}/><div className="header-breadcrumb">Workspace <Icon.Chevron /><span>{view === "overview" ? "Overview" : selected?.name || "Repository"}</span></div><div className="header-actions"><span className="local-label">Personal workspace</span><button className="icon-button" aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`} onClick={toggleTheme}>{theme === "dark" ? <Icon.Sun/> : <Icon.Moon/>}</button><span className="avatar" title={auth.user.name}>{auth.user.name.slice(0, 1).toUpperCase()}</span></div></header><div className="studio-body"><aside className={`studio-sidebar ${sidebarOpen ? "is-open" : ""}`}><div className="sidebar-top"><span className="eyebrow">WORKSPACE</span><button className={`nav-item ${view === "overview" ? "active" : ""}`} title="Overview" aria-label="Overview" onClick={() => {setView("overview");setSidebarOpen(false);}}><Icon.Grid/><span>Overview</span></button><button className="nav-connect" title="Connect repository" aria-label="Connect repository" onClick={() => {setConnectOpen(true);setSidebarOpen(false);}}><Icon.Plus/><span>Connect repository</span></button><div className="sidebar-repo-heading"><span>Repositories</span><span>{projects.length}</span></div><div className="sidebar-projects">{projects.map(p => <button className={`sidebar-project ${selectedId === p.id && view !== "overview" ? "selected" : ""}`} key={p.id} title={p.name} aria-label={p.name} onClick={() => openProject(p.id)}><span className="rail-repo-initial">{p.name.slice(0,2).toUpperCase()}</span><Icon.Repo/><span>{p.name}<small>{p.status === "ready" ? `${p.files || 0} source files` : p.status === "error" ? "Needs attention" : "Indexing in progress"}</small></span>{p.status === "indexing" && <i className="tiny-spinner"/>}</button>)}{!projects.length && <p className="sidebar-empty-copy">Your next discovery starts with a repository.</p>}</div>{selected && <div className="sidebar-project-nav"><span className="eyebrow">IN THIS REPOSITORY</span><button className={`nav-item ${view === "chat" ? "active" : ""}`} title="Conversation" aria-label="Conversation" onClick={() => openProject(selected.id)}><Icon.Code/><span>Conversation</span></button><button className={`nav-item ${view === "report" ? "active" : ""}`} title="Vulnerabilities" aria-label="Vulnerabilities" onClick={() => openProject(selected.id, "report")}><Icon.Shield/><span>Vulnerabilities</span></button></div>}</div><div className="sidebar-account"><span className="avatar">{auth.user.name.slice(0,1).toUpperCase()}</span><div><strong>{auth.user.name}</strong><span>Workspace owner</span></div><button className="icon-button" title="Log out" aria-label="Log out" onClick={signOut}><Icon.LogOut/></button></div></aside>{sidebarOpen && <button className="sidebar-scrim" aria-label="Close navigation" onClick={() => setSidebarOpen(false)}/>}<main className={`studio-main ${view === "chat" && selected?.status === "ready" ? "conversation-main" : ""}`}>{error && <div className="notice danger" role="alert"><span>{error}</span><button className="icon-button" aria-label="Dismiss error" onClick={() => setError("")}>×</button></div>}{view === "overview" || !selected ? <Dashboard projects={projects} user={auth.user} openProject={openProject} openConnect={() => setConnectOpen(true)} openReport={id => openProject(id,"report")}/> : view === "report" ? <ReportView project={selected} onClose={() => setView("chat")} onRefresh={loadProjects}/> : selected.status === "indexing" ? <IndexingView project={selected}/> : selected.status === "error" ? <section className="error-state"><span className="feature-icon"><Icon.Repo/></span><span className="eyebrow">REPOSITORY SETUP</span><h1>Something needs a closer look.</h1><p role="alert">{selected.error || "Repository setup could not complete."}</p><div className="hero-actions"><button className="button button-red" onClick={async () => {try {const recovered=await retryIngest(selected.id);updateProject(selected.id,recovered);setError("");}catch(error){setError(error.message);}}}>Retry setup</button><button className="button button-black" onClick={() => setView("report")}>View scan status</button><button className="button button-subtle" onClick={() => remove(selected.id)}>Remove repository</button></div></section> : <ChatPanel key={selected.id} project={selected} onAsk={send} onStop={() => activeRequest.current?.abort()} onViewReport={() => setView("report")} onDelete={() => remove(selected.id)} onRefresh={loadProjects}/>}</main></div>{connectOpen && <Dialog title="Connect a repository" onClose={() => !connecting && setConnectOpen(false)} className="connect-dialog"><span className="feature-icon"><Icon.Repo/></span><span className="eyebrow">BRING YOUR CODE INTO FOCUS</span><h2>Connect a repository.</h2><p>Paste a GitHub URL. We’ll prepare its index and run a security scan.</p>{error && <p role="alert" className="form-error">{error}</p>}<NewProjectPanel open={!connecting} onClose={() => setConnectOpen(false)} onCreate={create}/>{connecting && <p role="status">Connecting your repository…</p>}</Dialog>}</div>;
}
