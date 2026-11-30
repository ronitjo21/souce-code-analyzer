import React from "react";
import Icon from "./icons";
import CodeScene from "./CodeScene";

const steps = [
  ["Clone", "Connecting to the repository", "Creating a local copy of your source code."],
  ["Filter", "Finding the relevant files", "Separating source files from generated files and dependencies."],
  ["Scan", "Reviewing security patterns", "Semgrep is looking for patterns that need a closer look."],
  ["Split", "Organising the source", "Preparing code sections for search and retrieval."],
  ["Embed", "Building your code index", "Creating local embeddings so answers can reference your code."],
  ["Store", "Saving your workspace", "Persisting the index so you can return to it later."],
];

export default function IndexingView({ project }) {
  const current = Math.max(0, Math.min(5, Number(project.stageIndex) || 0));
  const progress = Number.isFinite(project.embedProgress) ? Math.max(0, Math.min(100, project.embedProgress)) : null;
  return (
    <section className="indexing-screen page-enter" aria-labelledby="indexing-heading">
      <div className="page-heading"><div><span className="eyebrow">REPOSITORY SETUP</span><h1 id="indexing-heading">Getting to know<br />your <em>codebase.</em></h1><p>Your repository is becoming a workspace you can explore.</p></div><span className="live-badge"><i /> Indexing</span></div>
      {project.pollingError && <div className="notice" role="status">{project.pollingError}</div>}
      <div className="indexing-card">
        <div className="indexing-workflow">
          <div className="indexing-repo"><span className="icon-box"><Icon.Repo /></span><div><strong>{project.name}</strong><span>{project.url?.replace(/^https?:\/\//, "")}</span></div><span className="step-counter">{current + 1} / 6</span></div>
          <ol className="indexing-steps" aria-label="Indexing progress">
            {steps.map(([label, title, description], i) => (
              <li key={label} className={i < current ? "complete" : i === current ? "current" : "waiting"} aria-current={i === current ? "step" : undefined}>
                <span className="step-symbol" aria-hidden="true">{i < current ? "✓" : i === current ? <span className="step-spinner" /> : <span />}</span>
                <div><div className="step-title"><strong>{label}</strong><span>{i < current ? "Complete" : i === current ? "In progress" : "Up next"}</span></div>{i === current && <><p>{description}</p>{i === 4 && progress !== null && <div className="real-progress"><progress value={progress} max="100" aria-label="Embedding progress" /><span>{progress}%</span></div>}</>}</div>
              </li>
            ))}
          </ol>
          <div className="indexing-current" role="status" aria-live="polite"><Icon.Sparkles /><span>{steps[current][1]}</span><span className="thinking-dots"><i /><i /><i /></span></div>
        </div>
        <div className="indexing-visual"><span className="eyebrow">SOURCE / EVIDENCE / ANSWERS</span><CodeScene project={project} stageIndex={current} /><div className="indexing-visual-copy"><h2>Your repository.<br />In context.</h2><p>Search, review, and ask questions.<br />Your source stays at the centre.</p></div></div>
      </div>
      <div className="indexing-bottom"><span><Icon.File /> {project.files > 0 ? `${project.files.toLocaleString()} source files` : "Discovering source files"}</span><span>{project.chunks > 0 ? `${project.chunks.toLocaleString()} code sections` : "Index is being prepared"}</span><span>Progress updates automatically</span></div>
    </section>
  );
}
