import { useState } from "react";
import type { Finding, Report as ReportT, Severity } from "../types";
import {
  SEVERITY_COLOR, SEVERITY_LABEL, SEVERITY_ORDER,
  gradeColor, summaryText, formatDate,
} from "../ui";

function GradeHero({ report }: { report: ReportT }) {
  const score = report.score ?? 0;
  const color = gradeColor(report.grade);
  return (
    <div className="panel hero section-gap">
      <div
        className="grade-ring"
        style={{ ["--v" as string]: score, ["--ring-color" as string]: color }}
      >
        <div className="grade-ring__inner">
          <div className="grade-ring__letter" style={{ color }}>{report.grade ?? "-"}</div>
          <div className="grade-ring__score">{score}/100</div>
        </div>
      </div>
      <div className="hero__meta">
        <h2>Security score</h2>
        <div className="hero__url">{report.target_url}</div>
        <div className="hero__summary">{summaryText(score, report.total_issues ?? 0)}</div>
        <SeverityChips counts={report.severity_counts} />
        {report.created_at && (
          <div className="history-date" style={{ marginTop: 10 }}>
            Scanned on {formatDate(report.created_at)}
          </div>
        )}
      </div>
    </div>
  );
}

function SeverityChips({ counts }: { counts: Record<Severity, number> | null }) {
  if (!counts) return null;
  return (
    <div className="chips">
      {SEVERITY_ORDER.map((sev) => {
        const n = counts[sev] ?? 0;
        return (
          <span className={`chip ${n === 0 ? "chip--muted" : ""}`} key={sev}>
            <span className="dot" style={{ background: SEVERITY_COLOR[sev] }} />
            {n} {SEVERITY_LABEL[sev]}
          </span>
        );
      })}
    </div>
  );
}

function CategoryBreakdown({ report }: { report: ReportT }) {
  if (!report.categories?.length) return null;
  return (
    <div className="panel section-gap">
      <div className="section-title">Category breakdown</div>
      <div className="cat-list">
        {report.categories.map((c) => (
          <div className="cat-row" key={c.category}>
            <div className="cat-name">{c.category}</div>
            <div className="cat-bar">
              <div
                className="cat-bar__fill"
                style={{ width: `${c.score}%`, background: gradeColor(c.grade) }}
              />
            </div>
            <div className="cat-score">{c.score} · {c.grade}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

function FindingCard({ f, defaultOpen }: { f: Finding; defaultOpen: boolean }) {
  const color = f.ok ? "var(--sev-pass)" : SEVERITY_COLOR[f.severity];
  return (
    <details className="finding" open={defaultOpen} style={{ ["--sev-color" as string]: color }}>
      <summary className="finding__head">
        <span className="sev-badge" style={{ background: color }}>
          {f.ok ? "Pass" : SEVERITY_LABEL[f.severity]}
        </span>
        <span className="finding__title">{f.title}</span>
        <span className="finding__cat">{f.category}</span>
        <span className="finding__toggle" aria-hidden="true" />
      </summary>
      <div className="finding__body">
        <div className="finding__desc">{f.description}</div>
        {f.evidence && <div className="evidence">{f.evidence}</div>}
        {!f.ok && (
          <div className="remediation">
            <strong>Recommendation: </strong>{f.remediation}
          </div>
        )}
        {(f.owasp || f.cwe) && (
          <div className="refs">
            {f.owasp && <span className="ref-badge">{f.owasp}</span>}
            {f.cwe && <span className="ref-badge ref-badge--cwe">{f.cwe}</span>}
          </div>
        )}
      </div>
    </details>
  );
}

function exportJson(report: ReportT) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `security-report-${report.id.slice(0, 8)}.json`;
  // Some browsers require the anchor to be in the DOM, and revoking the object
  // URL synchronously after click() can abort the download - defer it.
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function Report({ report }: { report: ReportT }) {
  const issues = report.findings.filter((f) => !f.ok);
  const passed = report.findings.filter((f) => f.ok);
  const [pdfBusy, setPdfBusy] = useState(false);

  async function downloadPdf() {
    setPdfBusy(true);
    try {
      // Lazily loaded so the PDF renderer stays out of the initial bundle.
      const { downloadReportPdf } = await import("../pdf/generateReport");
      await downloadReportPdf(report);
    } catch (e) {
      console.error("PDF generation failed", e);
    } finally {
      setPdfBusy(false);
    }
  }

  return (
    <div>
      <GradeHero report={report} />

      <div className="subhead section-gap no-print">
        <h3>Scan details</h3>
        <div className="toolbar">
          <button className="btn btn--ghost btn--sm" onClick={() => exportJson(report)}>
            Export JSON
          </button>
          <button className="btn btn--ghost btn--sm" onClick={downloadPdf} disabled={pdfBusy}>
            {pdfBusy ? "Preparing…" : "Download PDF"}
          </button>
        </div>
      </div>

      <CategoryBreakdown report={report} />

      <div className="section-gap">
        <div className="section-title">
          Issues found {issues.length > 0 && <span className="finding__cat">({issues.length})</span>}
        </div>
        {issues.length === 0 ? (
          <div className="empty-note">No security issues found.</div>
        ) : (
          issues.map((f, i) => (
            <FindingCard key={`${f.check_id}-${i}`} f={f} defaultOpen={f.severity === "critical" || f.severity === "high"} />
          ))
        )}
      </div>

      {passed.length > 0 && (
        <div className="section-gap">
          <div className="section-title" style={{ color: "var(--sev-pass)" }}>
            Passed checks <span className="finding__cat">({passed.length})</span>
          </div>
          {passed.map((f, i) => (
            <FindingCard key={`ok-${f.check_id}-${i}`} f={f} defaultOpen={false} />
          ))}
        </div>
      )}
    </div>
  );
}
