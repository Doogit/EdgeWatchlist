// U6.5: where keyboard and screen-reader focus goes when the page changes under it. A control that removes or disables
// itself would otherwise leave focus on nothing, and a link to another route would leave the reader part-way down it.
import { useEffect, useRef } from "react";
import { matchPath, useLocation } from "react-router";

const SITE = "Edge Watchlist";
/** A CVE page's title names no CVE: the ID goes in the address fragment only (ARCHITECTURE, "Per-CVE page"). */
const titleOf = (path: string) =>
  matchPath("/", path)
    ? SITE
    : `${
        matchPath("/check", path)
          ? "Check your devices"
          : matchPath("/cve/:id", path)
            ? "CVE details"
            : matchPath("/versions", path)
              ? "Lowest version with no listed CVE"
              : "Page not found"
      } - ${SITE}`;

/** Focuses an element that is not a control, such as a heading, without moving the page; -1 keeps it out of the Tab order. */
export function focusText(el: HTMLElement | null) {
  if (!el) return;
  el.tabIndex = -1;
  el.focus({ preventScroll: true });
}

const focusPageHeading = () => focusText(document.querySelector<HTMLElement>("main h1"));

/** For a button that goes away once used: its action, then focus on the page's heading. */
export const thenHeading = (act: () => void) => () => {
  act();
  focusPageHeading();
};

/**
 * Gives each route its title and, on a change of route, moves focus to the new page's heading. A page opened by a link
 * starts at its top. On Back the browser returns to the place left before the page is drawn again, so it stops short when
 * the page it leaves is shorter; the place is noted when a link is used and set again once the page is drawn.
 */
export function RouteFocus() {
  const route = useLocation();
  const shown = useRef<string | null>(null);
  const byLink = useRef(false);
  const left = useRef(new Map<string, number>()); // the place left, by path; in memory only
  useEffect(() => {
    const note = (e: MouseEvent) => {
      // Only a link that opens a route in this tab: not another site or document, a download, or a new tab or window.
      byLink.current = !(e.ctrlKey || e.metaKey || e.shiftKey) && e.target instanceof Element && e.target.closest('a[href^="#"]') !== null;
      if (byLink.current && shown.current !== null) left.current.set(shown.current, window.scrollY);
    };
    document.addEventListener("click", note, true); // Enter on a link is a click too
    return () => document.removeEventListener("click", note, true);
  }, []);
  // Runs on every navigation, also to the page already shown, so a click never counts for a later Back.
  useEffect(() => {
    const path = route.pathname;
    document.title = titleOf(path);
    // A CVE address in lower case is replaced by the upper-case one: the same page.
    if (shown.current !== null && shown.current.toLowerCase() !== path.toLowerCase()) {
      const place = byLink.current ? 0 : left.current.get(path);
      if (place !== undefined) window.scrollTo(0, place);
      focusPageHeading();
    }
    left.current.delete(path); // used once: a page left by Forward notes no place, so an old one must not stay
    shown.current = path;
    byLink.current = false;
  }, [route]);
  return null;
}
