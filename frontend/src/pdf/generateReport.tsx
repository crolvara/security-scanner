import { pdf } from "@react-pdf/renderer";
import type { Report } from "../types";
import { ReportPdf } from "./ReportPdf";

/** Build a filesystem-safe slug from the target URL for the download name. */
function slug(url: string): string {
  return url
    .replace(/^https?:\/\//, "")
    .replace(/[^a-z0-9.-]+/gi, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
}

/** Render the report to a PDF Blob and trigger a real file download. */
export async function downloadReportPdf(report: Report): Promise<void> {
  const blob = await pdf(<ReportPdf report={report} />).toBlob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `security-report-${slug(report.target_url) || report.id.slice(0, 8)}.pdf`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
