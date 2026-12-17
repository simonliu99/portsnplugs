import type { ReactNode } from 'react';
import { Panel } from './panel';

export function CenteredPage({ children }: { children: ReactNode }) {
  return (
    <main id="main-content" tabIndex={-1} className="grid flex-1 items-center px-4 py-8">
      <div className="mx-auto grid w-full max-w-md gap-4">
        <header><h1 className="text-xl font-semibold tracking-tight">Ports and Plugs</h1></header>
        <Panel flush>{children}</Panel>
      </div>
    </main>
  );
}
