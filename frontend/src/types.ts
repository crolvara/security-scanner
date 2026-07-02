export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  check_id: string;
  category: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
  ok: boolean;
  evidence: string | null;
  owasp: string | null;
  cwe: string | null;
}

export interface CategoryScore {
  category: string;
  score: number;
  grade: string;
  issue_count: number;
}

export interface Report {
  id: string;
  target_url: string;
  status: string;
  error: string | null;
  score: number | null;
  grade: string | null;
  severity_counts: Record<Severity, number> | null;
  total_issues: number | null;
  categories: CategoryScore[] | null;
  findings: Finding[];
  created_at: string | null;
}

export interface ScanSummary {
  id: string;
  target_url: string;
  status: string;
  score: number | null;
  grade: string | null;
  severity_counts: Record<Severity, number> | null;
  total_issues: number | null;
  created_at: string | null;
}

export interface DiffResult {
  available: boolean;
  current?: ScanSummary;
  previous?: ScanSummary;
  score_delta?: number;
  added?: Finding[];
  resolved?: Finding[];
  persisted?: Finding[];
  counts?: { added: number; resolved: number; persisted: number };
}

export type ScanEvent =
  | { type: "start"; total: number; categories: string[] }
  | { type: "check_start"; category: string }
  | { type: "check_done"; category: string; findings: Finding[] }
  | { type: "complete"; score: number; grade: string; total_issues: number }
  | { type: "saved"; scan: Report }
  | { type: "error"; message: string };
