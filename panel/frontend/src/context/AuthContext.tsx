import { createContext, useContext, useState, useEffect, ReactNode } from "react";
import { api, ApiError } from "../api";
import { logger } from "../utils/logger";
import { resetMenuDefault } from "../data/menuOptions";

interface User {
  id: string;
  email: string;
  role: string;
  impersonating?: boolean;
  impersonated_by?: string | null;
  impersonator_email?: string | null;
}

interface TwoFaChallenge {
  temp_token: string;
}

interface AuthContextType {
  user: User | null;
  login: (email: string, password: string) => Promise<TwoFaChallenge | null>;
  verify2fa: (tempToken: string, code: string) => Promise<void>;
  impersonateUser: (userId: string) => Promise<void>;
  stopImpersonating: () => Promise<void>;
  logout: () => void;
  loading: boolean;
}

const AuthContext = createContext<AuthContextType | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch("/api/auth/me", { credentials: "same-origin" })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data) setUser(data);
        // An account with no password and no authenticator re-authenticates by
        // signing in again with its identity provider. That callback redirects
        // to "/", so the way back to the page the user was actually on has to
        // be carried client-side.
        if (data && sessionStorage.getItem("dp:passkey-return")) {
          sessionStorage.removeItem("dp:passkey-return");
          window.location.replace("/account");
        }
      })
      .catch(() => { /* not logged in */ })
      .finally(() => setLoading(false));
  }, []);

  const login = async (email: string, password: string): Promise<TwoFaChallenge | null> => {
    const data = await api.post<{ user?: User; requires_2fa?: boolean; temp_token?: string }>("/auth/login", {
      email,
      password,
    });
    if (data.requires_2fa && data.temp_token) {
      return { temp_token: data.temp_token };
    }
    if (data.user) {
      resetMenuDefault();
      setUser(data.user);
    }
    return null;
  };

  const verify2fa = async (tempToken: string, code: string) => {
    const data = await api.post<{ user: User }>("/auth/2fa/verify", {
      temp_token: tempToken,
      code,
    });
    resetMenuDefault();
    setUser(data.user);
  };

  const impersonateUser = async (userId: string) => {
    const data = await api.post<{ user: User }>(`/users/${userId}/impersonate`);
    localStorage.removeItem("dp-active-server");
    resetMenuDefault();
    setUser(data.user);
    window.location.assign("/");
  };

  const stopImpersonating = async () => {
    const data = await api.post<{ user: User }>("/auth/stop-impersonating");
    localStorage.removeItem("dp-active-server");
    resetMenuDefault();
    setUser(data.user);
    window.location.assign("/users");
  };

  const logout = () => {
    api.post("/auth/logout").catch((e) => logger.error("Logout error:", e));
    // The selected server is per-BROWSER, not per-account, and the next account
    // to sign in here may not own it — a client owns no `servers` row at all, so
    // an inherited id makes `ServerScope` refuse every request with
    // "Server not found or access denied". Clearing it here stops the leak at
    // the source; `ServerContext` also self-heals a browser that is already dirty.
    localStorage.removeItem("dp-active-server");
    resetMenuDefault();
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, login, verify2fa, impersonateUser, stopImpersonating, logout, loading }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
