// U6.5: where keyboard and screen-reader focus goes when the page changes under it. A control that removes or disables
// itself would otherwise leave focus on nothing, and a link to another route would leave the reader part-way down it.
import { useEffect, useRef } from "react";
import { useLocation } from "react-router";

const SITE = "Edge Watchlist";
/** A CVE page's title names no CVE: the ID goes in the address fragment only (ARCHITECTURE, "Per-CVE page"). */
const titleOf = (path: string) =>
  path === "/" ? SITE : `${path === "/check" ? "Check your devices" : path.startsWith("/cve/") ? "CVE details" : "Page not found"} - ${SITE}`;

/** Focuses an element that is not a control, such as a heading; -1 keeps it out of the Tab order. */
export function focusText(el: HTMLElement | null) {
  if (!el) return;
  el.tabIndex = -1;
  el.focus();
}

export const focusPageHeading = () => focusText(document.querySelector<HTMLElement>("main h1"));

/** Gives each route its title and, on a change of route, starts the reader at the new page's heading. */
export function RouteFocus() {
  const path = useLocation().pathname;
  const shown = useRef<string | null>(null);
  useEffect(() => {
    document.title = titleOf(path);
    if (shown.current !== null && shown.current !== path) {
      window.scrollTo(0, 0);
      focusPageHeading();
    }
    shown.current = path;
  }, [path]);
  return null;
}
