import type { Severity } from "./types";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--sev-info)",
};

export function gradeColor(grade: string | null | undefined): string {
  switch ((grade || "").toUpperCase()) {
    case "A": return "var(--grade-a)";
    case "B": return "var(--grade-b)";
    case "C": return "var(--grade-c)";
    case "D": return "var(--grade-d)";
    case "E": return "var(--grade-e)";
    default: return "var(--grade-f)";
  }
}

/** English count phrase for findings: 1 → "1 issue", else "N issues". */
function problems(n: number): string {
  return `${n} ${n === 1 ? "issue" : "issues"}`;
}

export function summaryText(score: number, issues: number): string {
  if (score >= 90) {
    return issues === 0
      ? "Excellent security. No issues found."
      : `Excellent security — only ${problems(issues)} to review.`;
  }
  if (score >= 70) return `Solid baseline, but ${problems(issues)} to address.`;
  if (score >= 40) return `Notable risks — ${problems(issues)} to look into.`;
  return `Serious security gaps — ${problems(issues)} to fix urgently.`;
}

export function formatDate(iso: string | null): string {
  if (!iso) return "";
  try {
    return new Date(iso).toLocaleString("en-GB", {
      day: "2-digit", month: "2-digit", year: "numeric",
      hour: "2-digit", minute: "2-digit",
    });
  } catch {
    return iso;
  }
}
