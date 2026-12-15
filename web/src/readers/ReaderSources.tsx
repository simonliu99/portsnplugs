import { useEffect, useId, useState, type FormEvent, type MouseEvent } from 'react';
import { AppButton as Button } from '@/components/ui/app-button';
import { AppDialog } from '@/components/ui/app-dialog';
import { DataTable } from '@/components/ui/data-table';
import { FormField as Field } from '@/components/ui/form-field';
import { Notice } from '@/components/ui/notice';
import { Panel } from '@/components/ui/panel';
import type { Schema } from '../api';
import { useSession } from '../auth';
import { InventoryError, readInventory, type InventoryAsset } from '../inventory/api';
import { discoverReader, ReaderError, readReaderSources, writeReader, type ReaderSettings, type ReaderSource } from './api';

type Configuration = { sources: ReaderSource[]; assets: InventoryAsset[] };
type Dialog =
  | { action: 'create'; opener: HTMLButtonElement }
  | { action: 'edit' | 'delete'; opener: HTMLButtonElement; source: ReaderSource }
  | { action: 'enable'; opener: HTMLButtonElement; source: ReaderSource; identities: string[]; provenance: string };

type Adapter = Schema['SourceCreate']['adapter'];
const readerTypes = {
  nut: { title: 'UPS over NUT', asset: 'UPS', kind: 'ups', port: 3493 },
  'snmp-sentry': { title: 'Server Technology PDU over SNMP', asset: 'PDU', kind: 'pdu', port: 161 },
  'snmp-switch': { title: 'Dell OS9 switch over SNMP', asset: 'Switch', kind: 'switch', port: 161 },
} as const satisfies Record<Adapter, { title: string; asset: string; kind: string; port: number }>;

function isAdapter(value: unknown): value is Adapter {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(readerTypes, value);
}

function target(source: ReaderSource) {
  const host = source.host.includes(':') ? '[' + source.host + ']' : source.host;
  return host + ':' + source.port;
}

function SettingsFields({ source, availableAssets }: { source?: ReaderSource; availableAssets: InventoryAsset[] }) {
  const [existing, setExisting] = useState(false);
  const [adapter, setAdapter] = useState<Adapter>(source?.adapter ?? 'nut');
  const [clear, setClear] = useState(false);
  const type = readerTypes[adapter];
  const matching = availableAssets.filter((asset) => asset.kind === type.kind);
  const ups = source?.options && 'ups_name' in source.options ? source.options.ups_name : undefined;
  return (
    <>
      {!source && (
        <>
          <Field as="select" label="Reader type" name="adapter" value={adapter}
            onChange={(event) => {
              if (isAdapter(event.target.value)) setAdapter(event.target.value);
              setExisting(false);
            }}>
            {Object.entries(readerTypes).map(([value, type]) => <option key={value} value={value}>{type.title}</option>)}
          </Field>
          <Field as="select" label="Inventory asset" value={existing ? 'existing' : 'new'}
            onChange={(event) => setExisting(event.target.value === 'existing')}>
            <option value="new">Create a {type.asset}</option>
            <option value="existing" disabled={!matching.length}>Use an existing {type.asset}</option>
          </Field>
          {existing ? (
            <Field as="select" label={type.asset + ' asset'} name="asset_id" defaultValue="" required>
              <option value="" disabled>Select a {type.asset}</option>
              {matching.map((asset) => <option key={asset.id} value={asset.id}>{asset.name}</option>)}
            </Field>
          ) : (
            <Field label={type.asset + ' display name'} name="name" maxLength={120} required />
          )}
        </>
      )}
      <div className="grid gap-3 sm:grid-cols-[1fr_8rem]">
        <Field label="IP address" name="host" defaultValue={source?.host} maxLength={64} spellCheck={false} required mono />
        <Field key={adapter} label="Port" name="port" defaultValue={source?.port ?? type.port}
          type="number" min={1} max={65535} required />
      </div>
      {adapter === 'nut' ? (
        <Field label="NUT UPS name" name="ups_name" defaultValue={ups}
          pattern="[A-Za-z0-9._\x2d]{1,64}" maxLength={64} spellCheck={false} required mono />
      ) : (
        <>
          <Field label="SNMP community" name="community" type="password" maxLength={64} autoComplete="new-password"
            spellCheck={false} disabled={clear} />
          {source?.credential_set && (
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" name="clear_credential" checked={clear}
                onChange={(event) => setClear(event.target.checked)} />
              Clear the stored community
            </label>
          )}
        </>
      )}
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="Interval (seconds)" name="interval" type="number" defaultValue={source?.interval_seconds ?? 60}
          min={30} max={600} required />
        <Field label="Timeout (seconds)" name="timeout" type="number" defaultValue={source?.timeout_seconds ?? 10}
          min={1} max={60} required />
        <Field label="Freshness (seconds)" name="freshness" type="number" defaultValue={source?.freshness_seconds ?? 300}
          min={60} max={86400} required />
      </div>
      {source && <p className="text-sm text-muted-foreground">Saving disables this reader until you enable it again.</p>}
    </>
  );
}

export function ReaderSources({ observations, refresh, onChanged }: {
  observations: Schema['SourceState'][];
  refresh: number;
  onChanged: () => void;
}) {
  const { session, expire } = useSession();
  const [configuration, setConfiguration] = useState<Configuration | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [error, setError] = useState('');
  const [dialog, setDialog] = useState<Dialog>();
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const [discoveries, setDiscoveries] = useState<Record<string, Schema['EnableResult']>>({});
  const formId = useId();

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setLoading(true);
    setLoadError('');

    async function load() {
      try {
        const sources = await readReaderSources(signal);
        const next = sources === null ? null : { sources, assets: (await readInventory(signal)).inventory.assets };
        if (!signal.aborted) setConfiguration(next);
      } catch (failure: unknown) {
        if (signal.aborted) return;
        if (failure instanceof ReaderError || failure instanceof InventoryError) {
          if (failure.status === 401) {
            expire();
            return;
          }
          if (failure.status === 403) setConfiguration(null);
        }
        setLoadError(failure instanceof Error ? failure.message : 'Could not load reader sources.');
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [expire, refresh]);

  function open(next: Dialog) {
    setError('');
    setStale(false);
    setDialog(next);
  }

  function close() {
    setDialog(undefined);
    setError('');
  }

  function report(failure: unknown) {
    if (failure instanceof ReaderError && failure.status === 401) {
      expire();
      return;
    }
    setError(failure instanceof ReaderError ? failure.message : 'The reader request failed. Try again.');
    if (failure instanceof ReaderError && failure.status === 412) {
      setStale(true);
      onChanged();
    }
  }

  async function run(action: () => Promise<unknown>) {
    setBusy(true);
    setError('');
    try {
      await action();
      setDialog(undefined);
      onChanged();
    } catch (failure: unknown) {
      report(failure);
    } finally {
      setBusy(false);
    }
  }

  async function enable(source: ReaderSource, opener: HTMLButtonElement) {
    if (source.identity !== null) {
      await finishEnable(source);
      return;
    }
    setBusy(true);
    setError('');
    try {
      const discovered = await discoverReader(source, session.csrf_token);
      if (discovered.revision !== source.revision || discovered.bound_identity !== null) {
        throw new ReaderError(412, 'Reader source changed during discovery. Review the latest settings and try again.');
      }
      if (!discovered.identities.length) throw new ReaderError(502, 'The device did not report an identity.');
      open({ action: 'enable', opener, source, identities: discovered.identities, provenance: discovered.provenance });
    } catch (failure: unknown) {
      report(failure);
    } finally {
      setBusy(false);
    }
  }

  async function finishEnable(source: ReaderSource, identity?: string) {
    await run(async () => {
      const result = await writeReader({ action: 'enable', source, identity }, session.csrf_token);
      if (result && source.adapter !== 'nut') {
        setDiscoveries((previous) => ({ ...previous, [source.id]: result }));
      }
    });
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!dialog || busy || stale) return;
    const fields = new FormData(event.currentTarget);
    if (dialog.action === 'enable') {
      const identity = String(fields.get('identity') ?? '');
      if (dialog.identities.includes(identity)) {
        void finishEnable(dialog.source, identity);
      }
    } else if (dialog.action === 'delete') {
      void run(() => writeReader({ action: 'delete', source: dialog.source }, session.csrf_token));
    } else {
      const adapter = dialog.action === 'edit' ? dialog.source.adapter : fields.get('adapter');
      if (!isAdapter(adapter)) return;
      const community = String(fields.get('community') ?? '');
      const credential = fields.has('clear_credential') ? null : (community ? { community } : undefined);
      const settings: ReaderSettings = {
        host: String(fields.get('host')).trim(),
        port: Number(fields.get('port')),
        options: adapter === 'nut' ? { ups_name: String(fields.get('ups_name')).trim() } : {},
        ...(adapter !== 'nut' && credential !== undefined ? { credential } : {}),
        interval_seconds: Number(fields.get('interval')),
        timeout_seconds: Number(fields.get('timeout')),
        freshness_seconds: Number(fields.get('freshness')),
      };
      if (dialog.action === 'edit') {
        void run(() => writeReader({ action: 'edit', source: dialog.source, body: settings }, session.csrf_token));
      } else {
        const assetId = fields.get('asset_id');
        const asset = assetId ? { asset_id: String(assetId) } : { name: String(fields.get('name')).trim() };
        const body: Schema['SourceCreate'] = { ...settings, ...asset, adapter };
        void run(() => writeReader({ action: 'create', body }, session.csrf_token));
      }
    }
  }

  if (!configuration && !loadError) return null;
  const assets = configuration?.assets ?? [];
  const sources = configuration?.sources ?? [];
  const assigned = new Set(sources.map(({ asset_id }) => asset_id));
  const availableAssets = assets.filter(({ retired_at, id }) => retired_at === null && !assigned.has(id));
  const assetById = new Map(assets.map((asset) => [asset.id, asset]));
  const observationById = new Map(observations.map((observation) => [observation.id, observation]));
  const blocked = loading || busy || !!loadError;
  const title = dialog && {
    create: 'Add reader source', edit: 'Edit reader source', enable: 'Confirm device identity', delete: 'Delete reader source',
  }[dialog.action];

  function toggleSource(event: MouseEvent<HTMLButtonElement>, source: ReaderSource) {
    if (source.enabled) {
      void run(() => writeReader({ action: 'disable', source }, session.csrf_token));
    } else {
      void enable(source, event.currentTarget);
    }
  }

  return (
    <>
      <Panel title="Reader configuration" actions={configuration && (
        <Button disabled={blocked} onClick={(event) => open({ action: 'create', opener: event.currentTarget })}>
          Add reader source
        </Button>
      )}>
        {loadError && <Notice tone="neg">{loadError}</Notice>}
        {error && !dialog && <Notice tone="neg">{error}</Notice>}
        {configuration && sources.length === 0 && <p>No reader sources configured</p>}
        {sources.length > 0 && (
          <DataTable label="Reader sources">
            <DataTable.Head>
              <DataTable.Cell>Asset and target</DataTable.Cell>
              <DataTable.Cell>State</DataTable.Cell>
              <DataTable.Cell>Bound identity</DataTable.Cell>
              <DataTable.Cell>Latest observation</DataTable.Cell>
              <DataTable.Cell>Actions</DataTable.Cell>
            </DataTable.Head>
            {sources.map((source) => {
              const asset = assetById.get(source.asset_id);
              const observation = observationById.get(source.id);
              const snmp = source.adapter !== 'nut';
              const discovery = discoveries[source.id];
              return (
                <DataTable.Row key={source.id}>
                  <DataTable.Cell>
                    <strong>{asset?.name ?? source.asset_id}</strong>
                    <div className="link-proof">
                      {readerTypes[source.adapter].title} · {target(source)}
                      {'ups_name' in source.options && <> · {source.options.ups_name}</>}
                    </div>
                  </DataTable.Cell>
                  <DataTable.Cell>
                    {source.enabled ? 'Enabled' : 'Disabled'}
                    {source.restore_inhibited && <div className="link-proof">Needs re-enable after restore</div>}
                    {snmp && <div className="link-proof">{source.credential_set ? 'Community set' : 'Community needed'}</div>}
                  </DataTable.Cell>
                  <DataTable.Cell>{source.identity ?? 'Unconfirmed'}</DataTable.Cell>
                  <DataTable.Cell>
                    {observation?.quality ?? 'Unknown'}
                    {snmp && observation?.provenance && <div className="link-proof">{observation.provenance}</div>}
                    {discovery && (
                      <div className="link-proof">
                        {discovery.created} added · {discovery.adopted} adopted · {discovery.missing} missing
                        {discovery.skipped > 0 && <> · {discovery.skipped} skipped</>}
                      </div>
                    )}
                  </DataTable.Cell>
                  <DataTable.Cell>
                    <div className="flex flex-wrap gap-2">
                      <Button size="sm" variant="outline" disabled={blocked}
                        onClick={(event) => open({ action: 'edit', opener: event.currentTarget, source })}>Edit</Button>
                      <Button size="sm" variant="outline" disabled={blocked || (!source.enabled && !!asset?.retired_at)}
                        onClick={(event) => toggleSource(event, source)}>{source.enabled ? 'Disable' : 'Enable'}</Button>
                      <Button size="sm" variant="outline" disabled={blocked}
                        onClick={(event) => open({ action: 'delete', opener: event.currentTarget, source })}>Delete</Button>
                    </div>
                  </DataTable.Cell>
                </DataTable.Row>
              );
            })}
          </DataTable>
        )}
      </Panel>
      {dialog && title && (
        <AppDialog open title={title} opener={dialog.opener} onOpenChange={(open) => {
          if (!open && !busy) close();
        }} footer={
          <>
            <Button variant="outline" disabled={busy} onClick={close}>
              {stale ? 'Close' : 'Cancel'}
            </Button>
            <Button type="submit" form={formId} loading={busy} disabled={stale}
              variant={dialog.action === 'delete' ? 'destructive' : 'default'}>
              {dialog.action === 'enable' ? 'Confirm' : dialog.action === 'delete' ? 'Delete' : 'Save'}
            </Button>
          </>
        }>
          <form id={formId} className="flex flex-col gap-4" onSubmit={submit}>
            {error && <Notice tone="neg">{error}</Notice>}
            {(dialog.action === 'create' || dialog.action === 'edit') && (
              <SettingsFields source={dialog.action === 'edit' ? dialog.source : undefined}
                availableAssets={availableAssets} />
            )}
            {dialog.action === 'enable' && (
              <>
                <p>Compare the identity reported by {target(dialog.source)} with the
                  {dialog.source.adapter === 'snmp-switch' ? ' bridge MAC address' : ' serial number'} on the device.</p>
                {dialog.source.adapter !== 'nut' && <p>{dialog.provenance}</p>}
                <Field as="select" label="Device identity" name="identity"
                  defaultValue={dialog.identities.length === 1 ? dialog.identities[0] : ''} required>
                  {dialog.identities.length > 1 && <option value="" disabled>Select a serial number</option>}
                  {dialog.identities.map((identity) => <option key={identity} value={identity}>{identity}</option>)}
                </Field>
                <p>Confirm to connect this device to its inventory asset and start scheduled reads.</p>
              </>
            )}
            {dialog.action === 'delete' && <p>Delete this source and its readings? The inventory asset will remain.</p>}
          </form>
        </AppDialog>
      )}
    </>
  );
}
