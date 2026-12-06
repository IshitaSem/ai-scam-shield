/** Authentication & session lifecycle service (in-memory access token + HttpOnly refresh cookie). */

import {
  api,
  attemptTokenRefresh,
  readCsrfCookie,
  setAuthSessionTokens,
} from "./api";
import type {
  AuthTokenResponse,
  AuthUser,
  DeleteAccountRequest,
  DeleteAccountResponse,
  LoginRequest,
  LogoutResponse,
  RegisterRequest,
} from "@/types/api";

export async function registerUser(payload: RegisterRequest): Promise<AuthTokenResponse> {
  const res = await api.post<AuthTokenResponse>("/auth/register", payload, {
    includeCredentials: true,
    skipAuthRefresh: true,
  });
  setAuthSessionTokens(res.accessToken, res.csrfToken);
  return res;
}

export async function loginUser(payload: LoginRequest): Promise<AuthTokenResponse> {
  const res = await api.post<AuthTokenResponse>("/auth/login", payload, {
    includeCredentials: true,
    skipAuthRefresh: true,
  });
  setAuthSessionTokens(res.accessToken, res.csrfToken);
  return res;
}

export async function startDemoSession(): Promise<AuthTokenResponse> {
  const res = await api.post<AuthTokenResponse>("/auth/demo", undefined, {
    includeCredentials: true,
    skipAuthRefresh: true,
  });
  setAuthSessionTokens(res.accessToken, res.csrfToken);
  return res;
}

export async function fetchCurrentUser(): Promise<AuthUser> {
  return api.get<AuthUser>("/auth/me", { dedupe: false });
}

export async function restoreSession(): Promise<AuthUser | null> {
  const token = await attemptTokenRefresh();
  if (!token) {
    return null;
  }
  try {
    return await fetchCurrentUser();
  } catch {
    setAuthSessionTokens(null, null);
    return null;
  }
}

export async function logoutSession(): Promise<LogoutResponse> {
  const csrf = readCsrfCookie();
  try {
    return await api.post<LogoutResponse>("/auth/logout", undefined, {
      includeCredentials: true,
      skipAuthRefresh: true,
      extraHeaders: csrf ? { "X-CSRF-Token": csrf } : undefined,
    });
  } finally {
    setAuthSessionTokens(null, null);
  }
}

export async function deleteAccountSession(
  payload: DeleteAccountRequest,
): Promise<DeleteAccountResponse> {
  const csrf = readCsrfCookie();
  const res = await api.delete<DeleteAccountResponse>("/auth/me", {
    body: payload,
    includeCredentials: true,
    skipAuthRefresh: true,
    extraHeaders: csrf ? { "X-CSRF-Token": csrf } : undefined,
  });
  setAuthSessionTokens(null, null);
  return res;
}
