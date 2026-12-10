"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { apiRequest, setCsrfToken } from "@/lib/api-client";
import type { SessionProfile } from "@/types/api";

interface AuthContextValue {
  session: SessionProfile | null;
  loading: boolean;
  theme: "dark" | "light";
  toggleTheme: () => void;
  refreshSession: () => Promise<void>;
  setSessionDirect: (profile: SessionProfile | null) => void;
  hasPermission: (perm: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AppProviders({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 15_000,
            retry: 1,
            refetchOnWindowFocus: false,
          },
        },
      })
  );

  const [session, setSession] = useState<SessionProfile | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    if (typeof window !== "undefined") {
      const saved = window.localStorage.getItem("cs-theme");
      if (saved === "light") return "light";
    }
    return "dark";
  });

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next = prev === "dark" ? "light" : "dark";
      if (typeof window !== "undefined") {
        window.localStorage.setItem("cs-theme", next);
      }
      return next;
    });
  }, []);

  const setSessionDirect = useCallback(
    (profile: SessionProfile | null) => {
      setSession(profile);
      if (profile?.csrf_token) {
        setCsrfToken(profile.csrf_token);
      } else {
        setCsrfToken("");
      }
      queryClient.clear();
    },
    [queryClient]
  );

  const refreshSession = useCallback(async () => {
    setLoading(true);
    try {
      const me = await apiRequest<SessionProfile>("/auth/me");
      setSession(me);
      setCsrfToken(me.csrf_token);
    } catch {
      setSession(null);
      setCsrfToken("");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    apiRequest<SessionProfile>("/auth/me")
      .then((me) => {
        if (!active) return;
        setSession(me);
        setCsrfToken(me.csrf_token);
      })
      .catch(() => {
        if (!active) return;
        setSession(null);
        setCsrfToken("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const hasPermission = useCallback(
    (perm: string) => {
      if (!session) return false;
      return session.permissions.includes(perm);
    },
    [session]
  );

  return (
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider
        value={{
          session,
          loading,
          theme,
          toggleTheme,
          refreshSession,
          setSessionDirect,
          hasPermission,
        }}
      >
        {children}
      </AuthContext.Provider>
    </QueryClientProvider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AppProviders");
  }
  return ctx;
}
