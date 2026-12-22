"use client";

import { useRef, useState, type KeyboardEvent, type ReactNode } from "react";

export type Tab = { id: string; label: string; content: () => ReactNode };

/** Tabs with the usual keys: arrows, Home and End move, Tab goes into the panel. */
export function Tabs({ tabs }: { tabs: Tab[] }) {
  const [open, setOpen] = useState(tabs[0].id);
  const buttons = useRef(new Map<string, HTMLButtonElement>());
  const strip = useRef<HTMLDivElement>(null);
  const current = tabs.find((t) => t.id === open) ?? tabs[0];

  const show = (id: string) => {
    setOpen(id);
    strip.current?.scrollIntoView({ block: "start" });
  };
  const onKeyDown = (event: KeyboardEvent) => {
    const at = tabs.indexOf(current);
    const next = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    const tab = tabs[(next + tabs.length) % tabs.length];
    show(tab.id);
    buttons.current.get(tab.id)?.focus({ preventScroll: true });
  };

  return (
    <div className="tabs" ref={strip}>
      <div role="tablist" aria-label="Details" onKeyDown={onKeyDown}>
        {tabs.map((tab) => (
          <button
            key={tab.id}
            ref={(el) => {
              if (el) buttons.current.set(tab.id, el);
            }}
            type="button"
            role="tab"
            id={`tab-${tab.id}`}
            aria-selected={tab.id === current.id}
            aria-controls={`panel-${tab.id}`}
            tabIndex={tab.id === current.id ? 0 : -1}
            onClick={() => show(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </div>
      <div
        role="tabpanel"
        id={`panel-${current.id}`}
        aria-labelledby={`tab-${current.id}`}
        tabIndex={0}
        className="tabpanel"
      >
        <h2>{current.label}</h2>
        {current.content()}
      </div>
    </div>
  );
}
