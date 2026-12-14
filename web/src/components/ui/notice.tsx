import type { ReactNode } from 'react';
import { Alert, AlertDescription } from './alert';

export function Notice({ tone, action, children }: {
  tone?: 'neg' | 'warn';
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Alert
      role={tone === 'neg' ? 'alert' : 'status'}
      variant={tone === 'neg' ? 'destructive' : 'default'}
      className={tone === 'warn' ? 'border-warning bg-warning/10' : undefined}
    >
      <AlertDescription className="flex flex-wrap items-center justify-between gap-2 text-current">
        <span>{children}</span>
        {action}
      </AlertDescription>
    </Alert>
  );
}
