export interface ProgressRow {
  category: string;
  done: boolean;
  issues: number;
}

export function Progress({ rows }: { rows: ProgressRow[] }) {
  return (
    <div className="panel section-gap">
      <div className="section-title">
        <span className="spinner" /> Running checks…
      </div>
      <div className="progress-list">
        {rows.map((r) => (
          <div className="progress-item" key={r.category}>
            {r.done ? <span className="check-mark">DONE</span> : <span className="spinner" />}
            <span>{r.category}</span>
            {r.done && (
              <span className="count">
                {r.issues === 0 ? "no issues" : `${r.issues} ${r.issues === 1 ? "issue" : "issues"}`}
              </span>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
