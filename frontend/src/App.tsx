import { useCallback, useEffect, useRef, useState } from "react";
import { ScanForm } from "./components/ScanForm";
import { Progress, type ProgressRow } from "./components/Progress";
import { Report } from "./components/Report";
import { History } from "./components/History";
import { DiffView } from "./components/DiffView";
import {
  startScanStream, scanOpenApi, fetchHistory, fetchScan, fetchDiff,
  type StreamHandle, type OpenApiScanParams,
} from "./api";
import type { DiffResult, Report as ReportT, ScanEvent, ScanSummary } from "./types";

type Mode = "idle" | "scanning" | "report";

export default function App() {
  const [mode, setMode] = useState<Mode>("idle");
  const [busyLabel, setBusyLabel] = useState("Running checks…");
  const [rows, setRows] = useState<ProgressRow[]>([]);
  const [report, setReport] = useState<ReportT | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<ScanSummary[]>([]);
  const [copied, setCopied] = useState(false);
  const [diff, setDiff] = useState<DiffResult | null>(null);
  const [view, setView] = useState<"report" | "diff">("report");
  const streamRef = useRef<StreamHandle | null>(null);

  const loadHistory = useCallback(() => {
    fetchHistory().then(setHistory).catch(() => {});
  }, []);

  const openScan = useCallback((id: string, pushUrl = false) => {
    fetchScan(id)
      .then((r) => {
        setReport(r);
        setMode("report");
        setView("report");
        setDiff(null);
        setError(null);
        if (pushUrl) window.history.replaceState(null, "", `?scan=${id}`);
        window.scrollTo({ top: 0 });
      })
      .catch((e) => setError(String(e)));
  }, []);

  const compare = useCallback(() => {
    if (!report) return;
    fetchDiff(report.id)
      .then((d) => { setDiff(d); setView("diff"); window.scrollTo({ top: 0 }); })
      .catch((e) => setError(String(e)));
  }, [report]);

  useEffect(() => { loadHistory(); }, [loadHistory]);
  useEffect(() => () => streamRef.current?.close(), []);

  // Shareable link: open a scan referenced by ?scan=<id> on load.
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("scan");
    if (id) openScan(id);
  }, [openScan]);

  const handleEvent = useCallback((ev: ScanEvent) => {
    switch (ev.type) {
      case "start":
        setRows(ev.categories.map((c) => ({ category: c, done: false, issues: 0 })));
        break;
      case "check_done": {
        const issues = ev.findings.filter((f) => !f.ok).length;
        setRows((prev) => prev.map((r) => (r.category === ev.category ? { ...r, done: true, issues } : r)));
        break;
      }
      case "error":
        streamRef.current?.close();
        setError(ev.message);
        setMode("idle");
        break;
      case "saved":
        streamRef.current?.close();
        if (ev.scan.error) { setError(ev.scan.error); setMode("idle"); }
        else { setReport(ev.scan); setMode("report"); window.history.replaceState(null, "", `?scan=${ev.scan.id}`); }
        loadHistory();
        break;
    }
  }, [loadHistory]);

  function startUrlScan(params: { url: string; consent: boolean; jwt?: string }) {
    resetTransient("Running checks…");
    setMode("scanning");
    streamRef.current?.close();
    streamRef.current = startScanStream(params, handleEvent);
  }

  function startOpenApiScan(params: OpenApiScanParams) {
    resetTransient("Importing spec and scanning endpoints…");
    setMode("scanning");
    scanOpenApi(params)
      .then((r) => {
        setReport(r);
        setMode("report");
        window.history.replaceState(null, "", `?scan=${r.id}`);
        loadHistory();
      })
      .catch((e) => { setError(String(e.message || e)); setMode("idle"); });
  }

  function resetTransient(label: string) {
    setError(null);
    setReport(null);
    setRows([]);
    setDiff(null);
    setView("report");
    setBusyLabel(label);
  }

  function reset() {
    streamRef.current?.close();
    setReport(null);
    setError(null);
    setMode("idle");
    window.history.replaceState(null, "", window.location.pathname);
  }

  function copyLink() {
    if (!report) return;
    const link = `${window.location.origin}${window.location.pathname}?scan=${report.id}`;
    navigator.clipboard?.writeText(link).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }

  return (
    <>
      <header className="container masthead">
        <div className="brand">
          <div className="brand__logo">&gt;_</div>
          <div>
            <h1 className="brand__title">API Security Scanner</h1>
            <p className="brand__sub">Passive security audit of API endpoints</p>
          </div>
        </div>
      </header>

      <main className="container">
        {mode === "report" && report ? (
          <>
            <div className="subhead no-print">
              <button className="btn btn--ghost btn--sm" onClick={reset}>New scan</button>
              <div className="toolbar">
                {view === "diff" ? (
                  <button className="btn btn--ghost btn--sm" onClick={() => setView("report")}>
                    Back to report
                  </button>
                ) : (
                  <button className="btn btn--ghost btn--sm" onClick={compare}>Compare with previous</button>
                )}
                <button className="btn btn--ghost btn--sm" onClick={copyLink}>
                  {copied ? "Copied" : "Copy link"}
                </button>
              </div>
            </div>
            {view === "diff" && diff ? <DiffView diff={diff} /> : <Report report={report} />}
          </>
        ) : (
          <>
            <ScanForm scanning={mode === "scanning"} onScanUrl={startUrlScan} onScanOpenApi={startOpenApiScan} />
            {error && <div className="error-banner">{error}</div>}
            {mode === "scanning" && rows.length > 0 && <Progress rows={rows} />}
            {mode === "scanning" && rows.length === 0 && (
              <div className="panel section-gap">
                <div className="section-title"><span className="spinner" /> {busyLabel}</div>
              </div>
            )}
            {mode === "idle" && <History scans={history} onOpen={(id) => openScan(id, true)} />}
          </>
        )}
      </main>

      <footer className="container">
        API Security Scanner · Passive checks only · Scan only systems you are authorized to test.
      </footer>
    </>
  );
}
