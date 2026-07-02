import type { DiffResult, Finding } from "../types";
import { SEVERITY_COLOR, SEVERITY_LABEL, gradeColor, formatDate } from "../ui";

function MiniFinding({ f, muted }: { f: Finding; muted?: boolean }) {
  const color = SEVERITY_COLOR[f.severity];
  return (
    <div className="diff-row" style={{ opacity: muted ? 0.75 : 1 }}>
      <span className="sev-badge" style={{ background: color }}>{SEVERITY_LABEL[f.severity]}</span>
      <span className="diff-row__title">{f.title}</span>
      <span className="finding__cat">{f.category}</span>
    </div>
  );
}

function Group(
  { title, color, items, empty, muted }:
  { title: string; color: string; items: Finding[]; empty: string; muted?: boolean },
) {
  return (
    <div className="section-gap">
      <div className="section-title" style={{ color }}>
        {title} <span className="finding__cat">({items.length})</span>
      </div>
      {items.length === 0
        ? <div className="empty-note">{empty}</div>
        : items.map((f, i) => <MiniFinding key={`${f.check_id}-${i}`} f={f} muted={muted} />)}
    </div>
  );
}

export function DiffView({ diff }: { diff: DiffResult }) {
  if (!diff.available || !diff.current || !diff.previous) {
    return <div className="empty-note section-gap">No previous scan of this target to compare against.</div>;
  }
  const delta = diff.score_delta ?? 0;
  const improved = delta > 0;
  const deltaColor = delta === 0 ? "var(--text-faint)" : improved ? "var(--sev-pass)" : "var(--sev-critical)";

  return (
    <div>
      <div className="panel hero section-gap" style={{ gridTemplateColumns: "1fr", textAlign: "center" }}>
        <div className="diff-compare">
          <div className="diff-grade">
            <div className="history-grade" style={{ background: gradeColor(diff.previous.grade), width: 46, height: 46 }}>
              {diff.previous.grade ?? "—"}
            </div>
            <div className="history-date">{formatDate(diff.previous.created_at)}</div>
            <div className="history-date">{diff.previous.score}/100</div>
          </div>
          <div className="diff-arrow" style={{ color: deltaColor }}>-&gt;</div>
          <div className="diff-grade">
            <div className="history-grade" style={{ background: gradeColor(diff.current.grade), width: 46, height: 46 }}>
              {diff.current.grade ?? "—"}
            </div>
            <div className="history-date">{formatDate(diff.current.created_at)}</div>
            <div className="history-date">{diff.current.score}/100</div>
          </div>
        </div>
        <div style={{ marginTop: 14, fontSize: 18, fontWeight: 700, color: deltaColor }}>
          {delta === 0 ? "No change in score" : `${improved ? "+" : ""}${delta} points`}
        </div>
        <div className="hero__summary">
          {diff.counts?.resolved ?? 0} fixed · {diff.counts?.added ?? 0} new · {diff.counts?.persisted ?? 0} still active
        </div>
      </div>

      <Group title="Fixed" color="var(--sev-pass)" items={diff.resolved ?? []}
        empty="No issues fixed since the previous scan." />
      <Group title="New issues" color="var(--sev-critical)" items={diff.added ?? []}
        empty="No new issues — nothing got worse." />
      <Group title="Still active" color="var(--text-dim)" items={diff.persisted ?? []}
        empty="No carried-over issues." muted />
    </div>
  );
}
