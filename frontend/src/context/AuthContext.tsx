import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { registerSessionExpiredHandler, setAuthSessionTokens } from "@/services/api";
import {
  deleteAccountSession,
  fetchCurrentUser,
  loginUser,
  logoutSession,
  registerUser,
  restoreSession,
  startDemoSession,
} from "@/services/auth";
import type { AuthUser, LoginRequest, RegisterRequest } from "@/types/api";

export type AuthStatus = "loading" | "authenticated" | "unauthenticated";

interface AuthContextValue {
  user: AuthUser | null;
  status: AuthStatus;
  sessionNotice: string | null;
  clearSessionNotice: () => void;
  login: (payload: LoginRequest) => Promise<AuthUser>;
  register: (payload: RegisterRequest) => Promise<AuthUser>;
  enterDemoMode: () => Promise<AuthUser>;
  logout: () => Promise<void>;
  deleteAccount: (password: string) => Promise<void>;
  refreshUser: () => Promise<void>;
  updateLocalUserName: (fullName: string, initials: string) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);

  useEffect(() => {
    registerSessionExpiredHandler((reason) => {
      setUser(null);
      setStatus("unauthenticated");
      if (reason) setSessionNotice(reason);
    });
    return () => registerSessionExpiredHandler(null);
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const restored = await restoreSession();
        if (!active) return;
        if (restored) {
          setUser(restored);
          setStatus("authenticated");
        } else {
          setUser(null);
          setStatus("unauthenticated");
        }
      } catch {
        if (!active) return;
        setAuthSessionTokens(null, null);
        setUser(null);
        setStatus("unauthenticated");
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(async (payload: LoginRequest) => {
    const res = await loginUser(payload);
    setSessionNotice(null);
    setUser(res.user);
    setStatus("authenticated");
    return res.user;
  }, []);

  const register = useCallback(async (payload: RegisterRequest) => {
    const res = await registerUser(payload);
    setSessionNotice(null);
    setUser(res.user);
    setStatus("authenticated");
    return res.user;
  }, []);

  const enterDemoMode = useCallback(async () => {
    const res = await startDemoSession();
    setSessionNotice(null);
    setUser(res.user);
    setStatus("authenticated");
    return res.user;
  }, []);

  const logout = useCallback(async () => {
    try {
      await logoutSession();
    } catch {
      setAuthSessionTokens(null, null);
    } finally {
      setUser(null);
      setStatus("unauthenticated");
      setSessionNotice(null);
    }
  }, []);

  const deleteAccount = useCallback(async (password: string) => {
    await deleteAccountSession({ password });
    setAuthSessionTokens(null, null);
    setUser(null);
    setStatus("unauthenticated");
    setSessionNotice("Your account and personal data have been permanently deleted.");
  }, []);

  const refreshUser = useCallback(async () => {
    const me = await fetchCurrentUser();
    setUser(me);
  }, []);

  const updateLocalUserName = useCallback((fullName: string, initials: string) => {
    setUser((prev) => (prev ? { ...prev, fullName, initials } : prev));
  }, []);

  const clearSessionNotice = useCallback(() => setSessionNotice(null), []);

  return (
    <AuthContext.Provider
      value={{
        user,
        status,
        sessionNotice,
        clearSessionNotice,
        login,
        register,
        enterDemoMode,
        logout,
        deleteAccount,
        refreshUser,
        updateLocalUserName,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
