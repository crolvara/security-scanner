import type { DiffResult, Report, ScanEvent, ScanSummary } from "./types";

const EVENT_TYPES = ["start", "check_start", "check_done", "complete", "saved", "error"] as const;

export interface StreamHandle {
  close: () => void;
}

/**
 * Open an SSE stream that runs a scan and reports live progress.
 * EventSource is GET-only, so parameters travel as query string.
 */
export function startScanStream(
  params: { url: string; consent: boolean; jwt?: string },
  onEvent: (event: ScanEvent) => void,
): StreamHandle {
  const qs = new URLSearchParams({
    url: params.url,
    consent: String(params.consent),
  });
  if (params.jwt) qs.set("jwt", params.jwt);

  const es = new EventSource(`/api/scan/stream?${qs.toString()}`);
  // Guards against a stuck UI: once a terminal event arrives (or the caller
  // closes), a subsequent `onerror` must not fabricate a spurious failure; but
  // if the connection drops BEFORE a terminal event, we synthesize one so the
  // consumer leaves the "scanning" state instead of spinning forever.
  let finished = false;

  for (const type of EVENT_TYPES) {
    es.addEventListener(type, (e) => {
      let parsed: ScanEvent;
      try {
        parsed = JSON.parse((e as MessageEvent).data) as ScanEvent;
      } catch {
        return; // malformed frame - ignore, and crucially don't mark finished,
                // so a corrupt terminal frame still lets onerror recover the UI
      }
      onEvent(parsed);
      // Only now, after a terminal event is successfully delivered, suppress the
      // synthetic drop-error in onerror.
      if (type === "saved" || type === "error") finished = true;
    });
  }
  es.onerror = () => {
    es.close();
    if (!finished) {
      finished = true;
      onEvent({
        type: "error",
        message: "The connection to the server dropped before the scan finished. Please try again.",
      });
    }
  };

  return {
    close: () => {
      finished = true;
      es.close();
    },
  };
}

export interface OpenApiScanParams {
  specUrl?: string;
  specText?: string;
  jwt?: string;
  consent: boolean;
}

export async function scanOpenApi(params: OpenApiScanParams): Promise<Report> {
  const res = await fetch("/api/scan/openapi", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      spec_url: params.specUrl || null,
      spec_text: params.specText || null,
      jwt_token: params.jwt || null,
      consent: params.consent,
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(typeof data.detail === "string" ? data.detail : "Scanning the specification failed.");
  }
  return data as Report;
}

export async function fetchHistory(): Promise<ScanSummary[]> {
  const res = await fetch("/api/scans");
  if (!res.ok) throw new Error("Failed to load scan history.");
  const data = await res.json();
  return data.scans as ScanSummary[];
}

export async function fetchScan(id: string): Promise<Report> {
  const res = await fetch(`/api/scan/${id}`);
  if (!res.ok) throw new Error("Scan not found.");
  return (await res.json()) as Report;
}

export async function fetchDiff(id: string, against?: string): Promise<DiffResult> {
  const qs = against ? `?against=${against}` : "";
  const res = await fetch(`/api/scan/${id}/diff${qs}`);
  if (!res.ok) throw new Error("Comparison failed.");
  return (await res.json()) as DiffResult;
}
