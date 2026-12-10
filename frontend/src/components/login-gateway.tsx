"use client";

import React, { useEffect, useState } from "react";
import { Lock, Shield, UserCheck } from "lucide-react";
import { apiRequest, ApiClientError } from "@/lib/api-client";
import { useAuth } from "@/components/providers";
import type { SessionProfile } from "@/types/api";

interface BootstrapStatusResponse {
  needs_bootstrap: boolean;
  environment: string;
  demo_accounts: Array<{ role: string; email: string }>;
}

const DEMO_QUICK_CREDENTIALS: Record<string, string> = {
  "admin@cloudsentinel.local": "Admin!CloudSentinel#2026",
  "analyst@cloudsentinel.local": "Analyst!CloudSentinel#2026",
  "viewer@cloudsentinel.local": "Viewer!CloudSentinel#2026",
};

export function LoginGateway() {
  const { setSessionDirect, theme, toggleTheme } = useAuth();
  const [bootstrap, setBootstrap] = useState<BootstrapStatusResponse | null>(
    null
  );
  const [email, setEmail] = useState("admin@cloudsentinel.local");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [workspaceName, setWorkspaceName] = useState("Primary AWS Security");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  useEffect(() => {
    apiRequest<BootstrapStatusResponse>("/auth/bootstrap-status")
      .then((res) => {
        setBootstrap(res);
        if (res.needs_bootstrap) {
          setEmail("");
        }
      })
      .catch(() => {
        setBootstrap({
          needs_bootstrap: false,
          environment: "development",
          demo_accounts: [],
        });
      });
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg("");

    if (!email.trim() || !password) {
      setErrorMsg("Email and password are required.");
      return;
    }

    setSubmitting(true);
    try {
      if (bootstrap?.needs_bootstrap) {
        if (password.length < 10) {
          setErrorMsg("Administrator password must be at least 10 characters.");
          setSubmitting(false);
          return;
        }
        const profile = await apiRequest<SessionProfile>("/auth/bootstrap", {
          method: "POST",
          body: JSON.stringify({
            email: email.trim(),
            full_name: fullName.trim() || "Security Administrator",
            password,
            workspace_name: workspaceName.trim() || "Primary AWS Security",
          }),
        });
        setSessionDirect(profile);
      } else {
        const profile = await apiRequest<SessionProfile>("/auth/login", {
          method: "POST",
          body: JSON.stringify({
            email: email.trim(),
            password,
          }),
        });
        setSessionDirect(profile);
      }
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMsg(err.message);
      } else {
        setErrorMsg("Authentication service unreachable.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const selectDemoRole = (demoEmail: string) => {
    setEmail(demoEmail);
    setPassword(DEMO_QUICK_CREDENTIALS[demoEmail] || "");
    setErrorMsg("");
  };

  return (
    <div className="min-h-screen flex flex-col justify-between bg-slate-50 dark:bg-[#080d16] text-slate-900 dark:text-slate-100 p-6">
      <header className="max-w-6xl w-full mx-auto flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="h-9 w-9 rounded-lg bg-teal-600 text-white flex items-center justify-center">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <span className="font-bold tracking-tight text-base">
              CLOUDSENTINEL
            </span>
            <span className="block text-[11px] text-slate-500 dark:text-slate-400">
              Cloud Identity Threat Detection &amp; Attack-Path Intelligence
            </span>
          </div>
        </div>
        <button
          type="button"
          onClick={toggleTheme}
          className="px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-200/60 dark:hover:bg-slate-800"
        >
          {theme === "dark" ? "Light theme" : "Dark theme"}
        </button>
      </header>

      <main className="max-w-md w-full mx-auto my-10">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-7 shadow-sm">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-teal-600 dark:text-teal-400 mb-2">
            <Lock className="h-3.5 w-3.5" />
            <span>
              {bootstrap?.needs_bootstrap
                ? "Initial Workspace Bootstrap"
                : "Authenticated Security Console"}
            </span>
          </div>
          <h1 className="text-xl font-bold">
            {bootstrap?.needs_bootstrap
              ? "Create First Administrator"
              : "Sign in to CloudSentinel"}
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {bootstrap?.needs_bootstrap
              ? "Initialize your primary workspace and Argon2id-protected administrator account."
              : "Protected by Argon2id password hashing, HttpOnly sessions, double-submit CSRF tokens, and workspace RBAC."}
          </p>

          {errorMsg && (
            <div
              role="alert"
              className="mt-4 rounded-lg border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300"
            >
              {errorMsg}
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            {bootstrap?.needs_bootstrap && (
              <>
                <div>
                  <label
                    htmlFor="full-name"
                    className="block text-xs font-medium mb-1"
                  >
                    Full name
                  </label>
                  <input
                    id="full-name"
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-2 text-sm"
                    placeholder="Elena Rostova"
                  />
                </div>
                <div>
                  <label
                    htmlFor="ws-name"
                    className="block text-xs font-medium mb-1"
                  >
                    Workspace name
                  </label>
                  <input
                    id="ws-name"
                    type="text"
                    required
                    value={workspaceName}
                    onChange={(e) => setWorkspaceName(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-2 text-sm"
                  />
                </div>
              </>
            )}

            <div>
              <label
                htmlFor="login-email"
                className="block text-xs font-medium mb-1"
              >
                Work email
              </label>
              <input
                id="login-email"
                type="email"
                autoComplete="username"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-2 text-sm"
                placeholder="analyst@organization.example"
              />
            </div>

            <div>
              <label
                htmlFor="login-password"
                className="block text-xs font-medium mb-1"
              >
                Password
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#080d16] px-3 py-2 text-sm"
                placeholder="••••••••••••"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-teal-600 hover:bg-teal-500 text-white font-semibold py-2.5 text-sm transition disabled:opacity-50"
            >
              {submitting
                ? "Verifying credentials..."
                : bootstrap?.needs_bootstrap
                ? "Initialize Workspace"
                : "Sign In"}
            </button>
          </form>

          {!bootstrap?.needs_bootstrap &&
            bootstrap?.demo_accounts &&
            bootstrap.demo_accounts.length > 0 && (
              <div className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800">
                <div className="flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 mb-2.5">
                  <UserCheck className="h-3.5 w-3.5 text-teal-500" />
                  <span>Local Development Role Profiles (Synthetic Demo)</span>
                </div>
                <div className="grid grid-cols-3 gap-2">
                  {bootstrap.demo_accounts.map((acct) => (
                    <button
                      key={acct.email}
                      type="button"
                      onClick={() => selectDemoRole(acct.email)}
                      className="rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-2 text-left hover:border-teal-500 transition"
                    >
                      <span className="block text-[11px] font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {acct.role}
                      </span>
                      <span className="block text-[10px] text-slate-500 dark:text-slate-400 truncate">
                        {acct.email.split("@")[0]}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}
        </div>
      </main>

      <footer className="max-w-6xl w-full mx-auto text-center text-[11px] text-slate-500 dark:text-slate-500">
        Defensive cloud security analysis platform · Deterministic OCSF v1.1 &amp;
        MITRE ATT&amp;CK Cloud detections · All bundled demo telemetry is synthetic.
      </footer>
    </div>
  );
}
