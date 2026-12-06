/** Scanning endpoints for Message, Website/URL, and Email analysis. */

import { api } from "./api";
import type {
  EmailScanRequest,
  MessageScanRequest,
  ScanResult,
  WebsiteScanRequest,
} from "@/types/api";

export function scanMessage(payload: MessageScanRequest): Promise<ScanResult> {
  return api.post<ScanResult>("/scans/message", payload);
}

export function scanWebsite(payload: WebsiteScanRequest): Promise<ScanResult> {
  return api.post<ScanResult>("/scans/website", payload);
}

export function scanEmail(payload: EmailScanRequest): Promise<ScanResult> {
  return api.post<ScanResult>("/scans/email", payload);
}
