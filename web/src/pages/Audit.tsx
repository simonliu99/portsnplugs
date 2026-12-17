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
type AuditEntry = Schema['AuditEntry'];
type Details = AuditEntry['before'] | AuditEntry['after'];
type KeysOf<T> = T extends unknown ? keyof T : never;
type DetailKey = KeysOf<NonNullable<Details>>;
type Result = { data?: AuditPage; error?: string };

const actionLabels: Record<AuditEntry['action'], string> = {
  seed: 'Inventory seeded',
  export: 'Inventory exported',
  'account.create': 'Account created',
  'account.enable': 'Account enabled',
  'account.disable': 'Account disabled',
  'account.role': 'Account role changed',
  'account.reset': 'Account password reset',
  'account.list': 'Accounts listed',
  'account.password.change': 'Account password changed',
  'account.sessions.revoke': 'Account sessions revoked',
  'machine_credential.issue': 'Machine credential issued',
  'machine_credential.rotate': 'Machine credential rotated',
  'machine_credential.revoke': 'Machine credential revoked',
  'login.success': 'Signed in',
  'login.failed': 'Sign-in failed',
  'login.reenable': 'Sign-in reenabled',
  logout: 'Signed out',
  'readers.enable': 'Reader bindings reenabled',
  restore: 'Backup restored',
  'readers.commission': 'Reader commissioned',
  'readers.import': 'Reader snapshot imported',
  'readers.drift': 'Reader drift detected',
  'reader_source.create': 'Reader source created',
  'reader_source.update': 'Reader source updated',
  'reader_source.enable': 'Reader source enabled',
  'reader_source.disable': 'Reader source disabled',
  'reader_source.delete': 'Reader source deleted',
  'asset.create': 'Asset created',
  'asset.update': 'Asset updated',
  'asset.retire': 'Asset retired',
  'component.create': 'Component created',
  'component.update': 'Component updated',
  'component.retire': 'Component retired',
  'link.create': 'Link created',
  'link.replace': 'Link replaced',
  'link.end': 'Link ended',
  'site.update': 'Site updated',
  'inventory.import': 'Inventory imported',
};

const detailLabels: Record<DetailKey, string> = {
  a_asset: 'Endpoint A asset',
  a_component: 'Endpoint A component',
  adapter: 'Adapter',
  adopted_components: 'Adopted components',
  artifact_sha256: 'Backup SHA-256',
  asset_id: 'Asset ID',
  assets: 'Assets',
  b_asset: 'Endpoint B asset',
  b_component: 'Endpoint B component',
  bank_id: 'Bank ID',
  captured_at: 'Captured at',
  changed: 'Changed fields',
  code: 'Result code',
  created_components: 'Created components',
  credential_changed: 'Credential changed',
  description: 'Description',
  digest: 'Digest',
  enabled: 'Enabled',
  ended: 'Ended',
  ended_links: 'Ended links',
  file_sha256: 'Snapshot SHA-256',
  generation: 'Generation',
  has_management_address: 'Management address on file',
  identity_pinned: 'Identity pinned',
  inventory_revision: 'Inventory revision',
  kind: 'Kind',
  label: 'Label',
  management_address_changed: 'Management address changed',
  missing: 'Missing components',
  name: 'Name',
  outcome: 'Outcome',
  prior_event_id: 'Prior event ID',
  reenabled: 'Reenabled sources',
  refused: 'Refused sources',
  replacement_id: 'Replacement link',
  retired: 'Retired',
  retired_components: 'Retired components',
  role: 'Role',
  scopes: 'Scopes',
  seed_sha256: 'Seed SHA-256',
  source_id: 'Source ID',
  source_ids: 'Source IDs',
  source_site_name: 'Source site name',
  target_changed: 'Target changed',
};

const assetIDPattern = /^[a-z0-9][a-z0-9-]{0,63}$/;

function Values({ title, details }: { title: string; details: Details }) {
  if (!details) return null;
  return (
    <div>
      <strong>{title}</strong>
      <dl className="audit-values">
        {Object.entries(details).map(([key, value]) => (
          <div key={key}>
            <dt>{Object.hasOwn(detailLabels, key)
              ? detailLabels[key as DetailKey]
              : key.replaceAll('_', ' ').replace(/^./, (first) => first.toUpperCase())}</dt>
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
            {events.map((entry) => entry.action === 'unavailable' ? (
              <DataTable.Row key={entry.id}>
                <DataTable.Cell>{null}</DataTable.Cell>
                <DataTable.Cell><strong>Event unavailable</strong></DataTable.Cell>
                <DataTable.Cell>{null}</DataTable.Cell>
                <DataTable.Cell>{null}</DataTable.Cell>
                <DataTable.Cell>{null}</DataTable.Cell>
              </DataTable.Row>
            ) : (
              <DataTable.Row key={entry.id}>
                <DataTable.Cell>
                  <time dateTime={entry.occurred_at}>{timestamp(entry.occurred_at)}</time>
                </DataTable.Cell>
                <DataTable.Cell>
                  <strong>{actionLabels[entry.action]}</strong>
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
  const [assetID, setAssetID] = useState(() => {
    const initial = new URLSearchParams(window.location.search).get('asset_id') ?? '';
    return assetIDPattern.test(initial) ? initial : '';
  });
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
    const next = String(new FormData(event.currentTarget).get('asset_id') ?? '').trim();
    if (next && !assetIDPattern.test(next)) return;
    const url = new URL(window.location.href);
    if (next) url.searchParams.set('asset_id', next);
    else url.searchParams.delete('asset_id');
    window.history.replaceState(window.history.state, '', url);
    setAssetID(next);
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
          label="Asset ID" name="asset_id" mono maxLength={64} defaultValue={assetID}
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
