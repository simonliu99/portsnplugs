import { Button } from '@/components/ui/button';
import { DataTable } from '@/components/ui/data-table';
import { FormField as Field } from '@/components/ui/form-field';
import { Notice } from '@/components/ui/notice';
import { PageHeader } from '@/components/ui/page-header';
import { Panel } from '@/components/ui/panel';
import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { useRead, type Schema } from '../api';
import { useSession } from '../auth';
import { SiteMeta, timestamp } from './shared';

type Actor = Schema['AuditActor'];
type AuditPage = Schema['AuditPage'];
type Details = Schema['AuditEntry']['after'];
type Result = { data?: AuditPage; error?: string };

function Values({ title, details }: { title: string; details: Details }) {
  if (!details) return null;
  return (
    <div>
      <strong>{title}</strong>
      <dl className="audit-values">
        {Object.entries(details).map(([key, value]) => (
          <div key={key}>
            <dt>{key.replaceAll('_', ' ')}</dt>
            <dd>{Array.isArray(value) ? value.join(', ') : String(value ?? 'None')}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function AuditResults({ query, pickActor, older, newest }: {
  query: string;
  pickActor: (actor: Actor) => void;
  older: (id: number) => void;
  newest?: () => void;
}) {
  const { expire } = useSession();
  const [result, setResult] = useState<Result>();
  const [attempt, setAttempt] = useState(0);

  function refresh() {
    setResult(undefined);
    setAttempt((current) => current + 1);
  }

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await fetch('/api/v1/audit?' + query, {
          cache: 'no-store',
          signal: controller.signal,
        });
        if (controller.signal.aborted) return;
        if (response.status === 401) {
          expire();
          return;
        }
        if (response.status === 403) {
          setResult({ error: 'Access denied' });
          return;
        }
        if (!response.ok) throw new Error();
        const data = await response.json() as AuditPage;
        if (!controller.signal.aborted) setResult({ data });
      } catch {
        if (!controller.signal.aborted) setResult({ error: 'Could not load audit history' });
      }
    })();
    return () => controller.abort();
  }, [query, expire, attempt]);

  const next = result?.data?.next_cursor;
  const events = result?.data?.events ?? [];
  return (
    <>
      <div className="inventory-actions">
        <Button size="sm" onClick={refresh} disabled={!result}>Refresh</Button>
        {newest && <Button size="sm" onClick={newest}>Newest events</Button>}
        {next != null && <Button size="sm" onClick={() => older(next)}>Older events</Button>}
      </div>
      {result?.error && <Notice tone="neg">{result.error}</Notice>}
      {!result?.error && events.length === 0 && (
        <Panel flush><DataTable label="Audit events" loading={!result} empty="No matching events" /></Panel>
      )}
      {events.length > 0 && (
        <Panel flush>
          <DataTable label="Audit events">
            <DataTable.Head>
              <DataTable.Cell>Time</DataTable.Cell>
              <DataTable.Cell>Action</DataTable.Cell>
              <DataTable.Cell>Actor</DataTable.Cell>
              <DataTable.Cell>Subject</DataTable.Cell>
              <DataTable.Cell>Changes</DataTable.Cell>
            </DataTable.Head>
            {events.map((entry) => (
              <DataTable.Row key={entry.id}>
                <DataTable.Cell>
                  <time dateTime={entry.occurred_at}>{timestamp(entry.occurred_at)}</time>
                </DataTable.Cell>
                <DataTable.Cell>
                  <strong>{entry.action}</strong>
                  {entry.revision !== null && <div className="link-proof">Revision {entry.revision}</div>}
                </DataTable.Cell>
                <DataTable.Cell>
                  <Button size="sm" onClick={() => pickActor(entry.actor)}>{entry.actor.label}</Button>
                  <div className="link-proof">{entry.actor.kind}</div>
                </DataTable.Cell>
                <DataTable.Cell>
                  {entry.subject.kind}
                  {entry.subject.id && <div className="audit-subject">{entry.subject.id}</div>}
                </DataTable.Cell>
                <DataTable.Cell>
                  {(entry.before || entry.after) && (
                    <details className="audit-changes">
                      <summary>Details</summary>
                      <Values title="Before" details={entry.before} />
                      <Values title="After" details={entry.after} />
                    </details>
                  )}
                </DataTable.Cell>
              </DataTable.Row>
            ))}
          </DataTable>
        </Panel>
      )}
    </>
  );
}

function EditorAudit() {
  const [actor, setActor] = useState<Actor | null>(null);
  const [assetID, setAssetID] = useState('');
  const [cursor, setCursor] = useState<number>();
  const query = new URLSearchParams();
  if (actor) {
    query.set('actor_kind', actor.kind);
    if (actor.id) query.set('actor_id', actor.id);
  }
  if (assetID) query.set('asset_id', assetID);
  if (cursor !== undefined) query.set('cursor', String(cursor));
  const search = query.toString();

  function applyAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setAssetID(String(new FormData(event.currentTarget).get('asset_id') ?? '').trim());
    setCursor(undefined);
  }

  function pickActor(next: Actor | null) {
    setActor(next);
    setCursor(undefined);
  }

  return (
    <>
      <form className="inventory-actions audit-filters" onSubmit={applyAsset}>
        <Field
          label="Asset ID" name="asset_id" mono maxLength={64}
          pattern={'[a-z0-9][a-z0-9\\-]{0,63}'}
        />
        <Button type="submit">Filter by asset</Button>
        {actor && <Button type="button" onClick={() => pickActor(null)}>Clear actor filter for {actor.label}</Button>}
      </form>
      <AuditResults
        key={search} query={search} pickActor={pickActor} older={setCursor}
        newest={cursor === undefined ? undefined : () => setCursor(undefined)}
      />
    </>
  );
}

export function Audit() {
  const { session } = useSession();
  const { data: site, error, retry } = useRead('/api/v1/site');
  return (
    <>
      <PageHeader title="Audit" meta={site && <SiteMeta site={site} />} />
      {error && <Notice tone="neg" action={<Button onClick={retry}>Retry site details</Button>}>{error}</Notice>}
      {session.role === 'editor' ? <EditorAudit /> : (
        <Notice tone="neg">Access denied. Audit history requires editor access.</Notice>
      )}
    </>
  );
}
