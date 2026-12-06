/** Dashboard summary and backend health endpoints. */

import { api } from "./api";
import type { DashboardSummaryResponse, HealthResponse } from "@/types/api";

export function fetchDashboardSummary(includeDemo = true): Promise<DashboardSummaryResponse> {
  return api.get<DashboardSummaryResponse>("/dashboard/summary", {
    query: { include_demo: includeDemo },
  });
}

export function fetchHealth(): Promise<HealthResponse> {
  return api.get<HealthResponse>("/health");
}
