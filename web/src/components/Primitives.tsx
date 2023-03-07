import type { ReactNode } from "react";

import type { Tone } from "../lib/verdict";

export function Pill({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={"pill tone-" + tone}>{children}</span>;
}

export function Spinner({ label }: { label: string }) {
  return (
    <span className="spinner" role="status" aria-live="polite">
      <span className="spinner-dot" aria-hidden="true" />
      {label}
    </span>
  );
}

export function ErrorNote({ message }: { message: string }) {
  return (
    <div className="note error" role="alert">
      {message}
    </div>
  );
}

export function InfoNote({ message }: { message: string }) {
  return (
    <div className="note info" role="status">
      {message}
    </div>
  );
}

export function EmptyState({ title, hint }: { title: string; hint: string }) {
  return (
    <div className="empty">
      <p className="empty-title">{title}</p>
      <p className="empty-hint">{hint}</p>
    </div>
  );
}

export function StatCard({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: string;
  hint?: string;
  tone?: Tone;
}) {
  return (
    <div className={"stat" + (tone ? " tone-" + tone : "")}>
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      {hint !== undefined ? <span className="stat-hint">{hint}</span> : null}
    </div>
  );
}
