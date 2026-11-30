import React, { useState, useRef, useEffect } from "react";

export default function NewProjectPanel({ open, onClose, onCreate }) {
  const [url, setUrl] = useState("");
  const [token, setToken] = useState("");
  const [showToken, setShowToken] = useState(false);
  const inputRef = useRef(null);

  useEffect(() => {
    if (open) setTimeout(() => inputRef.current?.focus(), 180);
    if (!open) { setToken(""); setShowToken(false); }
  }, [open]);

  const submit = (e) => {
    e.preventDefault();
    if (!url.trim()) return;
    onCreate(url.trim(), token.trim());
    setUrl("");
    setToken("");
  };

  return (
    <div className={`new-project ${open ? "open" : ""}`}>
      <form onSubmit={submit} className="new-project-form">
        <label className="field-label" htmlFor="repository-url">GitHub repository URL</label>
        <input
          ref={inputRef}
          id="repository-url"
          type="url"
          required
          className="field-input"
          placeholder="https://github.com/owner/repo"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />

        {showToken ? (
          <>
            <label className="field-label" htmlFor="repository-token" style={{ marginTop: "0.75rem" }}>
              Access Token
              <span
                onClick={() => { setShowToken(false); setToken(""); }}
                style={{ marginLeft: "0.5rem", opacity: 0.5, cursor: "pointer", fontWeight: 400 }}
              >
                ✕ remove
              </span>
            </label>
            <input
              className="field-input"
              type="password"
              id="repository-token"
              autoComplete="off"
              placeholder="GitHub access token"
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </>
        ) : (
          <button
            type="button"
            onClick={() => setShowToken(true)}
            style={{
              background: "none", border: "none", padding: "0.4rem 0",
              color: "var(--accent)", cursor: "pointer", fontSize: "0.78rem",
              textAlign: "left", opacity: 0.75,
            }}
          >
            Private repository? Add an access token
          </button>
        )}

        <div className="new-project-actions">
          <button type="button" className="btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn-accent" disabled={!url.trim() || (showToken && !token.trim())}>
            Index repository
          </button>
        </div>
        <p className="field-hint">
          Python, JavaScript, TypeScript, Java, Go, and more. Private repositories need an access token.
        </p>
      </form>
    </div>
  );
}

