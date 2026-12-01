import React, { useId, useState } from "react";

export default function ProposalEditor({ value, original, onChange, disabled = false, initialEditing = false }) {
  const [editing, setEditing] = useState(initialEditing);
  const id = useId();
  const modified = value !== original;
  return <div className="proposal-editor">
    <div className="proposal-editor-toolbar">
      <span>{modified ? "Edited proposal" : "Proposed file"} · {value.split("\n").length} lines</span>
      <div>
        <button type="button" className="text-button" disabled={disabled} aria-pressed={editing} onClick={() => setEditing(!editing)}>{editing ? "Preview changes" : "Edit proposed file"}</button>
        {modified && <button type="button" className="text-button" disabled={disabled} onClick={() => onChange(original)}>Reset to suggestion</button>}
      </div>
    </div>
    {editing ? <>
      <label className="sr-only" htmlFor={id}>Edit complete proposed file</label>
      <textarea id={id} className="proposal-code-input" value={value} disabled={disabled} onChange={event => onChange(event.target.value)} spellCheck={false} autoCorrect="off" autoCapitalize="off" aria-describedby={`${id}-help`} wrap="off" />
      <p id={`${id}-help`} className="proposal-editor-help">Edit the complete file. Every edit clears the review checkbox. Changes save only when you apply them.</p>
    </> : <pre className="proposal-code-preview"><code>{value || "The proposal is empty. Edit the file or reset to the suggestion."}</code></pre>}
    {!value.trim() && <p role="alert" className="form-error">The proposed file cannot be empty.</p>}
  </div>;
}
