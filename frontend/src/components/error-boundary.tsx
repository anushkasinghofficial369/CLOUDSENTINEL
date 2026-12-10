"use client";

import React from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";

interface ErrorBoundaryState {
  error: Error | null;
}

/**
 * Console-level error boundary.
 *
 * A rendering fault in a single analyst view must never blank the whole security
 * console: analysts need to keep the triage context on screen and recover in place.
 * The boundary logs only the error type (never telemetry payloads or notes) and
 * offers a non-destructive retry that re-mounts the affected view.
 */
export class ConsoleErrorBoundary extends React.Component<
  { children: React.ReactNode; viewKey?: string },
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error) {
    // Deliberately narrow log payload: no props, no event data, no analyst notes.
    console.error("[cloudsentinel] view_render_error", error.name);
  }

  componentDidUpdate(prevProps: { viewKey?: string }) {
    if (prevProps.viewKey !== this.props.viewKey && this.state.error) {
      this.setState({ error: null });
    }
  }

  render() {
    if (!this.state.error) {
      return this.props.children;
    }
    return (
      <div
        role="alert"
        className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-6 space-y-3"
      >
        <div className="flex items-center gap-2 font-semibold">
          <AlertTriangle className="h-4 w-4 text-amber-500" />
          This view could not be rendered
        </div>
        <p className="text-sm text-slate-600 dark:text-slate-300">
          The rest of the console is unaffected. Retry the view, or reload the page
          if the problem persists. No telemetry or investigation data was modified.
        </p>
        <button
          type="button"
          onClick={() => this.setState({ error: null })}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <RotateCcw className="h-3.5 w-3.5" />
          Retry view
        </button>
      </div>
    );
  }
}
