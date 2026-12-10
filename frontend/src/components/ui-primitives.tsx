"use client";

import React from "react";
import { AlertTriangle, CheckCircle2, Info, Loader2 } from "lucide-react";

export function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    Critical:
      "bg-red-500/15 text-red-600 dark:text-red-300 border-red-500/30",
    High: "bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/30",
    Medium:
      "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
    Low: "bg-teal-500/15 text-teal-700 dark:text-teal-300 border-teal-500/30",
    Informational:
      "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
  };
  const cls = styles[severity] || styles.Informational;
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-md text-xs font-semibold border ${cls}`}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    New: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
    Acknowledged:
      "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/30",
    Investigating:
      "bg-purple-500/15 text-purple-700 dark:text-purple-300 border-purple-500/30",
    Resolved:
      "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    "False Positive":
      "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
    Completed:
      "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    "Completed with errors":
      "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
    Failed: "bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/30",
    Processing:
      "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
    Pending:
      "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-md text-xs font-medium border ${
        styles[status] || styles.Pending
      }`}
    >
      {status}
    </span>
  );
}

export function RiskScorePill({ score }: { score: number }) {
  let cls =
    "bg-teal-500/10 text-teal-700 dark:text-teal-300 border-teal-500/30";
  if (score >= 80) {
    cls = "bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/30";
  } else if (score >= 60) {
    cls =
      "bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/30";
  } else if (score >= 35) {
    cls =
      "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30";
  }
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-mono text-xs font-semibold border ${cls}`}
    >
      {score.toFixed(1)}
    </span>
  );
}

export function LoadingPanel({ label = "Loading security telemetry..." }: { label?: string }) {
  return (
    <div
      role="status"
      className="flex flex-col items-center justify-center py-16 text-slate-500 dark:text-slate-400 gap-3"
    >
      <Loader2 className="h-6 w-6 animate-spin text-teal-600 dark:text-teal-400" />
      <p className="text-sm">{label}</p>
    </div>
  );
}

export function ErrorBanner({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 flex items-center justify-between gap-4 text-sm text-red-700 dark:text-red-300"
    >
      <div className="flex items-center gap-2.5">
        <AlertTriangle className="h-4 w-4 shrink-0" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="px-3 py-1 rounded bg-red-500/20 hover:bg-red-500/30 font-medium text-xs"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1726] p-10 text-center">
      <Info className="h-7 w-7 mx-auto text-slate-400 mb-3" />
      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
        {title}
      </h3>
      <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-md mx-auto">
        {description}
      </p>
      {action && <div className="mt-4 flex justify-center">{action}</div>}
    </div>
  );
}

export function NoticeToast({
  notice,
  onClear,
}: {
  notice: { kind: "success" | "error"; text: string } | null;
  onClear: () => void;
}) {
  if (!notice) return null;
  const isOk = notice.kind === "success";
  return (
    <div
      role="status"
      className={`mb-4 rounded-lg border px-4 py-2.5 text-xs font-medium flex items-center justify-between gap-3 ${
        isOk
          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
          : "border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300"
      }`}
    >
      <div className="flex items-center gap-2">
        {isOk ? (
          <CheckCircle2 className="h-4 w-4 shrink-0" />
        ) : (
          <AlertTriangle className="h-4 w-4 shrink-0" />
        )}
        <span>{notice.text}</span>
      </div>
      <button
        type="button"
        onClick={onClear}
        className="opacity-75 hover:opacity-100 underline"
      >
        Dismiss
      </button>
    </div>
  );
}

export function PaginationControls({
  page,
  totalPages,
  total,
  onPageChange,
}: {
  page: number;
  totalPages: number;
  total: number;
  onPageChange: (nextPage: number) => void;
}) {
  if (total === 0) return null;
  return (
    <div className="flex items-center justify-between px-4 py-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
      <span>
        Total records: <strong className="text-slate-800 dark:text-slate-200">{total}</strong> · Page{" "}
        {page} of {totalPages}
      </span>
      <div className="flex items-center gap-2">
        <button
          type="button"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
          className="px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          Previous
        </button>
        <button
          type="button"
          disabled={page >= totalPages}
          onClick={() => onPageChange(page + 1)}
          className="px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          Next
        </button>
      </div>
    </div>
  );
}
