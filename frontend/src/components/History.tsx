import type { ScanSummary } from "../types";
import { gradeColor, formatDate } from "../ui";

interface Props {
  scans: ScanSummary[];
  onOpen: (id: string) => void;
}

export function History({ scans, onOpen }: Props) {
  if (!scans.length) return null;
  return (
    <div className="section-gap no-print">
      <div className="section-title">Recent scans</div>
      {scans.map((s) => (
        <div
          className="history-item"
          key={s.id}
          role="button"
          tabIndex={0}
          onClick={() => onOpen(s.id)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              onOpen(s.id);
            }
          }}
        >
          <div
            className="history-grade"
            style={{ background: gradeColor(s.grade) }}
          >
            {s.grade ?? "—"}
          </div>
          <div className="history-url">{s.target_url}</div>
          <div className="history-date">
            {s.total_issues ?? 0} issues · {formatDate(s.created_at)}
          </div>
        </div>
      ))}
    </div>
  );
}
