/** User notification feed and mark-as-read endpoints. */

import { api } from "./api";
import type { NotificationReadResponse, NotificationsResponse } from "@/types/api";

export function fetchNotifications(): Promise<NotificationsResponse> {
  return api.get<NotificationsResponse>("/notifications");
}

export function markNotificationRead(notificationId: string): Promise<NotificationReadResponse> {
  return api.patch<NotificationReadResponse>(`/notifications/${encodeURIComponent(notificationId)}/read`);
}
