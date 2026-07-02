import { useState } from "react";

export type ScanMode = "url" | "openapi";

interface Props {
  scanning: boolean;
  onScanUrl: (params: { url: string; consent: boolean; jwt?: string }) => void;
  onScanOpenApi: (params: { specUrl?: string; specText?: string; consent: boolean; jwt?: string }) => void;
}

export function ScanForm({ scanning, onScanUrl, onScanOpenApi }: Props) {
  const [mode, setMode] = useState<ScanMode>("url");
  const [url, setUrl] = useState("");
  const [specUrl, setSpecUrl] = useState("");
  const [specText, setSpecText] = useState("");
  const [jwt, setJwt] = useState("");
  const [showJwt, setShowJwt] = useState(false);
  const [consent, setConsent] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function switchMode(next: ScanMode) {
    setError(null); // don't carry a stale error across modes
    setMode(next);
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!consent) {
      setError("You must confirm that you are authorized to scan this target.");
      return;
    }
    if (mode === "url") {
      if (!url.trim()) return setError("Please enter an API address to scan.");
      onScanUrl({ url: url.trim(), consent, jwt: jwt.trim() || undefined });
    } else {
      if (!specUrl.trim() && !specText.trim()) {
        return setError("Provide the OpenAPI spec URL or paste it as text.");
      }
      onScanOpenApi({
        specUrl: specUrl.trim() || undefined,
        specText: specText.trim() || undefined,
        consent,
        jwt: jwt.trim() || undefined,
      });
    }
  }

  return (
    <form className="panel" onSubmit={submit}>
      <div className="seg no-print" role="tablist" aria-label="Scan input mode">
        <button type="button" role="tab" id="tab-url" aria-controls="scan-panel" aria-selected={mode === "url"}
          className={mode === "url" ? "seg__btn seg__btn--active" : "seg__btn"}
          onClick={() => switchMode("url")} disabled={scanning}>
          Single URL
        </button>
        <button type="button" role="tab" id="tab-openapi" aria-controls="scan-panel" aria-selected={mode === "openapi"}
          className={mode === "openapi" ? "seg__btn seg__btn--active" : "seg__btn"}
          onClick={() => switchMode("openapi")} disabled={scanning}>
          OpenAPI / Swagger
        </button>
      </div>

      <div id="scan-panel" role="tabpanel" aria-labelledby={mode === "url" ? "tab-url" : "tab-openapi"}>
        {mode === "url" ? (
          <div className="form-row">
            <label htmlFor="scan-url" className="sr-only">API URL to scan</label>
            <input id="scan-url" className="input input--url" placeholder="https://example.com/api"
              value={url} onChange={(e) => setUrl(e.target.value)} disabled={scanning} autoFocus spellCheck={false} />
            <button className="btn" type="submit" disabled={scanning}>
              {scanning ? "Scanning…" : "Scan"}
            </button>
          </div>
        ) : (
          <>
            <div className="form-row">
              <label htmlFor="spec-url" className="sr-only">OpenAPI specification URL</label>
              <input id="spec-url" className="input input--url" placeholder="https://example.com/openapi.json (spec URL)"
                value={specUrl} onChange={(e) => setSpecUrl(e.target.value)} disabled={scanning} spellCheck={false} />
              <button className="btn" type="submit" disabled={scanning}>
                {scanning ? "Importing…" : "Import and scan"}
              </button>
            </div>
            <label htmlFor="spec-text" className="field-label">…or paste the spec content (JSON/YAML)</label>
            <textarea id="spec-text" className="textarea" placeholder='{ "openapi": "3.0.0", "servers": [...], "paths": { ... } }'
              value={specText} onChange={(e) => setSpecText(e.target.value)} disabled={scanning} spellCheck={false} />
          </>
        )}
      </div>

      <button type="button" className="btn btn--ghost btn--sm no-print" style={{ marginTop: 12 }}
        onClick={() => setShowJwt((v) => !v)}>
        {showJwt ? "Hide JWT" : "Analyze JWT token (optional)"}
      </button>

      {showJwt && (
        <>
          <label htmlFor="jwt-input" className="field-label">JWT token to analyze (inspected only, signature is not verified)</label>
          <textarea id="jwt-input" className="textarea" placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
            value={jwt} onChange={(e) => setJwt(e.target.value)} disabled={scanning} spellCheck={false} />
        </>
      )}

      <div className="consent">
        <input id="consent" type="checkbox" checked={consent}
          onChange={(e) => setConsent(e.target.checked)} disabled={scanning} />
        <label htmlFor="consent">
          I confirm that I own this target or have explicit permission to scan it.
          The scanner performs passive, non-invasive checks only.
        </label>
      </div>

      {error && <div className="error-banner">{error}</div>}
    </form>
  );
}
