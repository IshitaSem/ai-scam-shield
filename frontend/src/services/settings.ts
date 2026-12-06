/** User profile and privacy settings endpoints. */

import { api } from "./api";
import type { SettingsPatchRequest, SettingsResponse } from "@/types/api";

export function fetchSettings(): Promise<SettingsResponse> {
  return api.get<SettingsResponse>("/settings");
}

export function updateSettings(payload: SettingsPatchRequest): Promise<SettingsResponse> {
  return api.patch<SettingsResponse>("/settings", payload);
}
