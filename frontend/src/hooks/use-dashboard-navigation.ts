"use client";

import { useCallback, useState } from "react";
import type { NavSectionId } from "@/components/dashboard-shell";

const VALID_SECTIONS = new Set<NavSectionId>([
  "overview",
  "events",
  "findings",
  "identities",
  "graph",
  "rules",
  "sources",
  "investigations",
  "settings",
]);

export function useDashboardNavigation() {
  const [activePage, setActivePageState] = useState<NavSectionId>(() => {
    if (typeof window !== "undefined") {
      const hash = window.location.hash.replace(/^#/, "") as NavSectionId;
      if (VALID_SECTIONS.has(hash)) return hash;
    }
    return "overview";
  });

  const setActivePage = useCallback((next: NavSectionId) => {
    setActivePageState(next);
    if (typeof window !== "undefined") {
      window.history.replaceState(null, "", `#${next}`);
    }
  }, []);

  return { activePage, setActivePage };
}
