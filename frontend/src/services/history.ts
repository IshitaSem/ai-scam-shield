/** Scan history listing, detail lookup, deletion, and CSV/JSON export. */

import { api, apiRequestBlob } from "./api";
import type {
  DeleteScanResponse,
  ScanHistoryResponse,
  ScanResult,
} from "@/types/api";

export interface HistoryQueryParams {
  q?: string;
  type?: string;
  risk?: string;
  include_demo?: boolean;
  page?: number;
  limit?: number;
}

export function fetchScans(params: HistoryQueryParams = {}): Promise<ScanHistoryResponse> {
  return api.get<ScanHistoryResponse>("/scans", {
    query: {
      q: params.q,
      type: params.type ?? "all",
      risk: params.risk ?? "all",
      include_demo: params.include_demo ?? true,
      page: params.page ?? 1,
      limit: params.limit ?? 10,
    },
  });
}

export function fetchScanDetail(scanId: string): Promise<ScanResult> {
  return api.get<ScanResult>(`/scans/${encodeURIComponent(scanId)}`);
}

export function deleteScan(scanId: string): Promise<DeleteScanResponse> {
  return api.delete<DeleteScanResponse>(`/scans/${encodeURIComponent(scanId)}`);
}

export function exportScansReport(
  format: "csv" | "json",
  params: Omit<HistoryQueryParams, "page" | "limit"> = {},
): Promise<{ blob: Blob; filename: string }> {
  return apiRequestBlob("/scans/export", {
    format,
    q: params.q,
    type: params.type ?? "all",
    risk: params.risk ?? "all",
    include_demo: params.include_demo ?? true,
  });
}
