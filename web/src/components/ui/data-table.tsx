import { Children, cloneElement, createContext, isValidElement, useContext, type ReactNode } from 'react';
import { Skeleton } from './skeleton';
import { Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow } from './table';

const InTableHead = createContext(false);

type CellProps = { children: ReactNode; href?: string };

function Cell({ children, href }: CellProps) {
  if (useContext(InTableHead)) return <TableHead scope="col">{children}</TableHead>;
  return (
    <TableCell>
      {href ? <a href={href} className="after:absolute after:inset-0">{children}</a> : children}
    </TableCell>
  );
}

function Head({ children }: { children: ReactNode }) {
  return (
    <TableHeader className="bg-muted/50">
      <TableRow><InTableHead.Provider value>{children}</InTableHead.Provider></TableRow>
    </TableHeader>
  );
}

function Row({ children, href }: { children: ReactNode; href?: string }) {
  return (
    <TableRow className={href ? 'relative focus-within:bg-muted/50' : undefined}>
      {href ? Children.toArray(children).map((cell, index) =>
        index === 0 && isValidElement<CellProps>(cell) && cell.type === Cell ? cloneElement(cell, { href }) : cell
      ) : children}
    </TableRow>
  );
}

function DataTableRoot({ children, label, caption, loading, empty }: {
  children?: ReactNode;
  label?: string;
  caption?: ReactNode;
  loading?: boolean;
  empty?: ReactNode;
}) {
  if (!children) {
    if (!loading) return <div className="px-4 py-6 text-sm text-muted-foreground">{empty ?? 'Nothing here'}</div>;
    return (
      <Table aria-label={label} aria-busy="true">
        <TableBody aria-hidden="true">
          {[1, 2, 3].map((row) => (
            <TableRow key={row}>
              <TableCell><Skeleton className="h-4 w-2/3" /></TableCell>
              <TableCell><Skeleton className="h-4 w-1/2" /></TableCell>
              <TableCell><Skeleton className="h-4 w-3/4" /></TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  const rows = Children.toArray(children);
  const first = rows[0];
  const hasHead = isValidElement(first) && first.type === Head;
  return (
    <Table aria-label={caption ? undefined : label}>
      {caption && <TableCaption className="caption-top my-0 p-2 text-left font-medium">{caption}</TableCaption>}
      {hasHead && first}
      <TableBody>{hasHead ? rows.slice(1) : rows}</TableBody>
    </Table>
  );
}

export const DataTable = Object.assign(DataTableRoot, { Head, Row, Cell });
