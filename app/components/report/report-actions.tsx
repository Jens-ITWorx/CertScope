"use client";

import { useEffect, useRef, useState } from "react";
import { ChevronIcon } from "./report-utils";

function RefreshIcon() {
  return <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 12a8 8 0 1 1-2.5-5.8L20 8.5M20 4v4.5h-4.5" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round"/></svg>;
}
function ShareIcon() {
  return <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 16V3m0 0L7 8m5-5 5 5M5 13v7h14v-7" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round"/></svg>;
}

type ReportActionsProps = {
  loading: boolean;
  onReinspect?: () => void;
  onInspectAnother: () => void;
  onShare: () => void;
  onExportJson: () => void;
  onExportMarkdown: () => void;
};

export function ReportActions({ loading, onReinspect, onInspectAnother, onShare, onExportJson, onExportMarkdown }: ReportActionsProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [desktopExportOpen, setDesktopExportOpen] = useState(false);
  const [mobileExportOpen, setMobileExportOpen] = useState(false);
  const desktopRef = useRef<HTMLDivElement | null>(null);
  const mobileRef = useRef<HTMLDivElement | null>(null);
  const desktopExportRef = useRef<HTMLButtonElement>(null);
  const mobileActionsRef = useRef<HTMLButtonElement>(null);
  const mobileExportRef = useRef<HTMLButtonElement>(null);

  const close = () => {
    setMobileOpen(false);
    setDesktopExportOpen(false);
    setMobileExportOpen(false);
  };

  useEffect(() => {
    if (!mobileOpen && !desktopExportOpen && !mobileExportOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      if (mobileExportOpen) {
        setMobileExportOpen(false);
        mobileExportRef.current?.focus();
      } else {
        close();
        (mobileOpen ? mobileActionsRef : desktopExportRef).current?.focus();
      }
    };
    const onPointerDown = (event: PointerEvent) => {
      if (![desktopRef.current, mobileRef.current].some((element) => element?.contains(event.target as Node))) close();
    };
    document.addEventListener("keydown", onKeyDown);
    document.addEventListener("pointerdown", onPointerDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("pointerdown", onPointerDown);
    };
  }, [mobileOpen, desktopExportOpen, mobileExportOpen]);

  const controls = (variant: "desktop" | "mobile") => {
    const exportOpen = variant === "desktop" ? desktopExportOpen : mobileExportOpen;
    const setExportOpen = variant === "desktop" ? setDesktopExportOpen : setMobileExportOpen;
    const exportId = variant + "-export-options";
    const finishExport = (download: () => void) => {
      download();
      close();
      (variant === "mobile" ? mobileActionsRef : desktopExportRef).current?.focus();
    };
    return <>
      {onReinspect && <button type="button" className="ghost-button action-reinspect" title="Run this inspection again" onClick={() => { close(); onReinspect(); }} disabled={loading}><RefreshIcon /><span className="action-label">{loading ? "Inspecting…" : "Re-inspect"}</span></button>}
      <button type="button" className="ghost-button inspect-another-btn" onClick={() => { close(); onInspectAnother(); }}><span>Inspect another<span className="action-tail"> host</span></span></button>
      <button type="button" className="ghost-button share-btn" title={onReinspect ? "Opening this link runs a new inspection. Export to keep this snapshot." : "Share the offline demo"} aria-label="Share" onClick={() => { close(); onShare(); }}><ShareIcon /><span className="action-label">Share</span></button>
      <div className="export-control"><button ref={variant === "desktop" ? desktopExportRef : mobileExportRef} type="button" className="ghost-button export-btn" aria-expanded={exportOpen} aria-controls={exportId} onClick={() => setExportOpen((open) => !open)}>Export <ChevronIcon /></button>{exportOpen && <div id={exportId} className="export-popover" aria-label="Export report"><button type="button" onClick={() => finishExport(onExportJson)}>JSON</button><button type="button" onClick={() => finishExport(onExportMarkdown)}>Markdown</button></div>}</div>
    </>;
  };

  return <><div ref={desktopRef} className="report-actions">{controls("desktop")}</div><div ref={mobileRef} className="mobile-action-menu"><button ref={mobileActionsRef} type="button" className="ghost-button actions-toggle" aria-expanded={mobileOpen} aria-controls="mobile-report-actions" onClick={() => { if (mobileOpen) close(); else setMobileOpen(true); }}><span className="actions-word">Actions</span> <ChevronIcon /></button>{mobileOpen && <div id="mobile-report-actions" className="actions-popover" aria-label="Report actions">{controls("mobile")}</div>}</div></>;
}
