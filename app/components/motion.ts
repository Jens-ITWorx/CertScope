"use client";

import { flushSync } from "react-dom";

/** True unless the Motion toggle (or reduced-motion preference) turned motion off. */
export function motionAllowed() {
  if (typeof document === "undefined") return false;
  const motion = document.documentElement.dataset.motion;
  if (motion === "off") return false;
  if (motion === "on") return true;
  return !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/**
 * Runs a state update inside a same-document View Transition when motion is
 * allowed and the browser supports it; otherwise applies it directly.
 */
export function withViewTransition(update: () => void): Promise<void> {
  type Transition = { ready: Promise<void>; finished: Promise<void>; updateCallbackDone: Promise<void> };
  const start = typeof document !== "undefined" ? (document as Document & { startViewTransition?: (callback: () => void) => Transition }).startViewTransition : undefined;
  if (!start || !motionAllowed()) {
    flushSync(update);
    return Promise.resolve();
  }
  const transition = start.call(document, () => flushSync(update));
  // A newer transition (a quick second click) skips this one; that is expected, not an error.
  const ignore = () => {};
  transition.ready.catch(ignore);
  transition.finished.catch(ignore);
  // Resolves once the new DOM is in place, so callers can focus or scroll into it.
  return transition.updateCallbackDone.catch(ignore);
}
