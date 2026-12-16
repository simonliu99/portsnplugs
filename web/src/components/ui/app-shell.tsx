import { cn } from 'cn';
import { Menu } from 'lucide-react';
import type { ReactNode } from 'react';
import { Button, buttonVariants } from './button';
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from './sheet';

type NavigationItem = { label: string; href: string; icon: ReactNode };
type SidebarProps = { items: readonly NavigationItem[]; active: string };

function SidebarContent({ items, active }: SidebarProps) {
  return (
    <>
      <a href="/networking" className="w-fit px-3 text-base font-semibold tracking-tight text-foreground no-underline">
        Ports and Plugs
      </a>
      <nav aria-label="Inventory" className="grid gap-1">
        {items.map(({ href, icon, label }) => (
          <a
            key={href}
            href={href}
            aria-current={active === href ? 'page' : undefined}
            className={cn(buttonVariants({ variant: active === href ? 'secondary' : 'ghost' }),
              'justify-start text-foreground no-underline')}
          >
            <span aria-hidden="true">{icon}</span>
            {label}
          </a>
        ))}
      </nav>
    </>
  );
}

const tabClass = 'flex min-h-12 min-w-0 flex-1 flex-col items-center justify-center gap-1 px-1 text-xs text-muted-foreground no-underline aria-[current=page]:font-semibold aria-[current=page]:text-foreground';

export function AppShell({ items, moreItems = [], active, children }: SidebarProps & {
  moreItems?: readonly NavigationItem[];
  children: ReactNode;
}) {
  const sidebar = <SidebarContent items={[...items, ...moreItems]} active={active} />;
  return (
    <div className="grid min-h-dvh grid-cols-[12rem_minmax(0,1fr)] max-[599px]:grid-cols-1 lg:grid-cols-[14rem_minmax(0,1fr)]">
      <Button asChild className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50">
        <a href="#main-content">Skip to main content</a>
      </Button>
      <aside aria-label="Ports and Plugs" className="border-r bg-sidebar max-[599px]:hidden">
        <div className="sticky top-0 grid max-h-dvh gap-6 overflow-y-auto px-3 py-5">{sidebar}</div>
      </aside>
      <main id="main-content" tabIndex={-1} className="mx-auto grid w-full min-w-0 max-w-7xl content-start gap-4 p-4 max-[599px]:pb-20 sm:p-6">
        {children}
      </main>
      <nav
        aria-label="Inventory"
        className="fixed inset-x-0 bottom-0 z-30 hidden border-t bg-sidebar px-1 pt-1 pb-[max(0.25rem,env(safe-area-inset-bottom))] max-[599px]:flex"
      >
        {items.map(({ href, icon, label }) => (
          <a key={href} href={href} aria-current={active === href ? 'page' : undefined} className={tabClass}>
            <span className="[&>svg]:size-4" aria-hidden="true">{icon}</span>
            {label}
          </a>
        ))}
        {moreItems.length > 0 && (
          <Sheet>
            <SheetTrigger asChild>
              <Button variant="ghost" className={cn(tabClass, 'h-auto rounded-none aria-expanded:text-foreground')}>
                <Menu aria-hidden="true" />
                More
              </Button>
            </SheetTrigger>
            <SheetContent
              side="bottom"
              showCloseButton={false}
              aria-describedby={undefined}
              className="max-h-dvh gap-4 overflow-y-auto rounded-t-xl px-3 pb-[max(1rem,env(safe-area-inset-bottom))]"
            >
              <SheetHeader><SheetTitle>More</SheetTitle></SheetHeader>
              {sidebar}
            </SheetContent>
          </Sheet>
        )}
      </nav>
    </div>
  );
}
