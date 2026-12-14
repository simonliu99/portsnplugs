import type { ReactNode } from 'react';

export function PageHeader({ title, back, meta, actions }: {
  title: string;
  back?: { href: string; label: string };
  meta?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-3 border-b pb-4">
      <div className="grid gap-1">
        {back && <a href={back.href} className="text-sm">← {back.label}</a>}
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {meta && <div className="text-sm text-muted-foreground">{meta}</div>}
      </div>
      {actions}
    </header>
  );
}
