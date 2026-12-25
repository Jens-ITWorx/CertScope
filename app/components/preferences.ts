"use client";

import { useCallback, useEffect, useState } from "react";

export type Preferences = { motion: boolean; presentation: boolean; shortcuts: boolean };

const STORAGE_KEY = "certscope.preferences";

function readStored(): Partial<Preferences> {
  try {
    const parsed = JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "{}") as unknown;
    if (typeof parsed !== "object" || parsed === null) return {};
    const record = parsed as Record<string, unknown>;
    return {
      ...(typeof record.motion === "boolean" ? { motion: record.motion } : {}),
      ...(typeof record.presentation === "boolean" ? { presentation: record.presentation } : {}),
      ...(typeof record.shortcuts === "boolean" ? { shortcuts: record.shortcuts } : {}),
    };
  } catch {
    return {};
  }
}

/**
 * Motion, presentation mode and single-key shortcuts. The first two are written
 * to <html> as data attributes, which the stylesheet uses to pause every
 * animation or raise contrast. Motion defaults to the operating system's
 * reduced-motion setting until chosen. Shortcuts can be switched off because
 * speech input and unsteady typing trigger them by accident (WCAG 2.1.4).
 */
export function usePreferences() {
  const [preferences, setPreferences] = useState<Preferences>({ motion: true, presentation: false, shortcuts: true });
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    const stored = readStored();
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    // Reading browser-only settings has to wait until after hydration.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setPreferences({ motion: stored.motion ?? !reduced, presentation: stored.presentation ?? false, shortcuts: stored.shortcuts ?? true });
    setLoaded(true);
  }, []);

  useEffect(() => {
    if (!loaded) return;
    const root = document.documentElement;
    root.dataset.motion = preferences.motion ? "on" : "off";
    root.dataset.presentation = preferences.presentation ? "on" : "off";
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(preferences));
    } catch { /* Storage can be unavailable; the setting then lasts for this page only. */ }
  }, [loaded, preferences]);

  const toggleMotion = useCallback(() => setPreferences((current) => ({ ...current, motion: !current.motion })), []);
  const togglePresentation = useCallback(() => setPreferences((current) => ({ ...current, presentation: !current.presentation })), []);
  const toggleShortcuts = useCallback(() => setPreferences((current) => ({ ...current, shortcuts: !current.shortcuts })), []);
  return { preferences, toggleMotion, togglePresentation, toggleShortcuts };
}

/** True when a key event comes from a field where letters must be typed, not used as shortcuts. */
export function isTypingTarget(target: EventTarget | null) {
  return target instanceof HTMLElement && Boolean(target.closest("input, textarea, select, [contenteditable='true']"));
}
