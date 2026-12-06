/** Safety Centre awareness articles and emergency recovery endpoints. */

import { api } from "./api";
import type {
  SafetyArticleDetail,
  SafetyArticlesResponse,
  SafetyEmergencyResponse,
} from "@/types/api";

export function fetchSafetyArticles(q?: string): Promise<SafetyArticlesResponse> {
  return api.get<SafetyArticlesResponse>("/safety/articles", {
    query: { q },
  });
}

export function fetchSafetyArticleDetail(slug: string): Promise<SafetyArticleDetail> {
  return api.get<SafetyArticleDetail>(`/safety/articles/${encodeURIComponent(slug)}`);
}

export function fetchEmergencyGuidance(): Promise<SafetyEmergencyResponse> {
  return api.get<SafetyEmergencyResponse>("/safety/emergency");
}
