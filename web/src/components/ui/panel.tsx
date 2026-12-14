import { cn } from 'cn';
import type { ReactNode } from 'react';
import { Card, CardContent, CardHeader } from './card';

export function Panel({ title, actions, flush, children }: {
  title?: ReactNode;
  actions?: ReactNode;
  flush?: boolean;
  children: ReactNode;
}) {
  return (
    <section className="min-w-0" aria-label={typeof title === 'string' ? title : undefined}>
      <Card className={cn('gap-4', flush ? 'py-0' : 'py-4')}>
        {(title || actions) && (
          <CardHeader className="flex flex-wrap items-center justify-between gap-3 px-4 sm:px-5">
            {title && <h2 className="font-semibold">{title}</h2>}
            {actions}
          </CardHeader>
        )}
        <CardContent className={flush ? 'px-0' : 'px-4 sm:px-5'}>{children}</CardContent>
      </Card>
    </section>
  );
}
