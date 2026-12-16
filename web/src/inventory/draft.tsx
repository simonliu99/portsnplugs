import { AppButton as Button } from '@/components/ui/app-button';
import { Checkbox } from '@/components/ui/checkbox';
import { AppDialog as Dialog } from '@/components/ui/app-dialog';
import { FormField as Field } from '@/components/ui/form-field';
import { Notice } from '@/components/ui/notice';
import { Spinner } from '@/components/ui/spinner';
import { useEffect, useId, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { useSession } from '../auth';
import {
  InventoryError, readInventory, validationMessages, writeInventory,
  type AssetKind, type ComponentKind, type Endpoint, type Inventory, type InventoryAsset,
  type InventoryComponent, type InventoryLink, type LinkKind, type Mutation, type Snapshot,
  type ValidationField,
} from './api';

export const assetLabels: Record<AssetKind, string> = { switch: 'switch', node: 'node', pdu: 'PDU', ups: 'UPS' };
export const componentLabels: Record<InventoryComponent['kind'], string> = {
  port: 'port', interface: 'interface', psu: 'PSU inlet', bank: 'bank', outlet: 'outlet', lag: 'LAG',
};
export const componentKinds: Record<AssetKind, ComponentKind[]> = {
  switch: ['port'], node: ['interface', 'psu'], pdu: ['bank', 'outlet'], ups: [],
};

export type Draft =
  | { type: 'addAsset'; kind: AssetKind }
  | { type: 'editAsset' | 'retireAsset'; assetId: string }
  | { type: 'addComponent'; assetId: string; kind: ComponentKind }
  | { type: 'editComponent' | 'retireComponent'; assetId: string; componentId: string }
  | { type: 'addLink'; kind?: LinkKind; endpoint?: Endpoint }
  | { type: 'replaceLink' | 'endLink'; linkId: string };

const linkTypes = {
  ethernet: { name: 'Ethernet', a: 'port', b: 'interface', aLabel: 'Switch port', bLabel: 'Node interface' },
  power_feed: { name: 'Power feed', a: 'outlet', b: 'psu', aLabel: 'PDU outlet', bLabel: 'Node PSU inlet' },
} as const;

export function endpointName(inventory: Inventory, endpoint: Endpoint) {
  const asset = inventory.assets.find(({ id }) => id === endpoint.asset_id);
  const component = asset?.components.find(({ id }) => id === endpoint.component_id);
  return [asset?.name ?? endpoint.asset_id, component?.label ?? endpoint.component_id].join(' / ');
}

function endpointValue(endpoint?: Endpoint) {
  return endpoint ? endpoint.asset_id + '/' + endpoint.component_id : '';
}

function endpointOptions(inventory: Inventory, kind: ComponentKind) {
  return inventory.assets.filter((asset) => !asset.retired_at).flatMap((asset) =>
    asset.components.filter((component) => component.kind === kind && !component.retired_at).map((component) => ({
      value: endpointValue({ asset_id: asset.id, component_id: component.id }),
      label: asset.name + ' / ' + component.label,
    }))
  );
}

type FieldFeedback = {
  message: (field: ValidationField) => string | undefined;
  clear: (...fields: ValidationField[]) => void;
};

function Choice({ label, value, options, onChange, error }: {
  label: string;
  value: string;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
  error?: string;
}) {
  const unavailable = value && !options.some((option) => option.value === value);
  return (
    <Field as="select" label={label} required value={value} error={error}
      onChange={(event) => onChange(event.currentTarget.value)}>
      <option value="" disabled>Select {label.toLowerCase()}</option>
      {unavailable && <option value={value} disabled>Unavailable ({value})</option>}
      {options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
    </Field>
  );
}

function linkEndpoint(value: string): Endpoint {
  const [asset_id, component_id] = value.split('/');
  return { asset_id, component_id };
}

function LinkForm({ formId, inventory, initialLink, initialKind, endpoint, linkId, submit, feedback }: {
  formId: string;
  inventory: Inventory;
  initialLink?: InventoryLink;
  initialKind?: LinkKind;
  endpoint?: Endpoint;
  linkId?: string;
  submit: (mutation: Mutation) => void;
  feedback: FieldFeedback;
}) {
  const [kind, setKind] = useState(initialLink?.kind ?? initialKind ?? 'ethernet');
  const types = linkTypes[kind];
  const first = endpointOptions(inventory, types.a);
  const second = endpointOptions(inventory, types.b);
  const initialValue = endpointValue(endpoint);
  const [a, setA] = useState(endpointValue(initialLink?.a) || (first.some(({ value }) => value === initialValue) ? initialValue : ''));
  const [b, setB] = useState(endpointValue(initialLink?.b) || (second.some(({ value }) => value === initialValue) ? initialValue : ''));
  const [error, setError] = useState('');
  const confirmationError = feedback.message('confirmed');
  const confirmationErrorId = useId();

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const evidence_note = String(fields.get('evidence')).trim();
    if (!first.some(({ value }) => value === a) || !second.some(({ value }) => value === b) || !evidence_note) {
      setError('Choose two available endpoints and enter an evidence note');
      return;
    }
    if (!fields.has('confirmed')) return;
    setError('');
    const body = { kind, a: linkEndpoint(a), b: linkEndpoint(b), confirmed: true as const, evidence_note };
    submit(linkId ? { operation: 'editLink', linkId, body } : { operation: 'addLink', body });
  }

  return (
    <form id={formId} className="entry-form" onSubmit={onSubmit}>
      {error && <Notice tone="neg">{error}</Notice>}
      <Choice label="Link type" value={kind} error={feedback.message('kind')}
        options={Object.entries(linkTypes).map(([value, type]) => ({
        value, label: type.name,
      }))} onChange={(value) => {
        if (value === 'ethernet' || value === 'power_feed') setKind(value);
        setA('');
        setB('');
        setError('');
        feedback.clear('kind', 'a', 'b', 'confirmed');
      }} />
      <Choice label={types.aLabel} value={a} options={first} error={feedback.message('a')} onChange={(value) => {
        setA(value);
        feedback.clear('a', 'confirmed');
      }} />
      <Choice label={types.bLabel} value={b} options={second} error={feedback.message('b')} onChange={(value) => {
        setB(value);
        feedback.clear('b', 'confirmed');
      }} />
      <Field as="textarea" label="Evidence note" name="evidence" required
        error={feedback.message('evidence_note')} onChange={() => feedback.clear('evidence_note')} />
      <Checkbox key={JSON.stringify([kind, a, b])} label="I verified these endpoints" name="confirmed" required
        aria-invalid={confirmationError ? true : undefined}
        aria-describedby={confirmationError ? confirmationErrorId : undefined}
        onChange={() => feedback.clear('confirmed')} />
      {confirmationError && <p id={confirmationErrorId} className="text-sm text-destructive">{confirmationError}</p>}
    </form>
  );
}

function draftTitle(draft: Draft) {
  switch (draft.type) {
    case 'addAsset': return 'Add ' + assetLabels[draft.kind];
    case 'editAsset': return 'Edit asset';
    case 'retireAsset': return 'Retire asset';
    case 'addComponent': return 'Add ' + componentLabels[draft.kind];
    case 'editComponent': return 'Edit component';
    case 'retireComponent': return 'Retire component';
    case 'addLink': return 'Add link';
    case 'replaceLink': return 'Replace link';
    case 'endLink': return 'End link';
  }
}

function draftItems(draft: Draft, inventory: Inventory) {
  const asset = 'assetId' in draft ? inventory.assets.find(({ id }) => id === draft.assetId) : undefined;
  const component = 'componentId' in draft ? asset?.components.find(({ id }) => id === draft.componentId) : undefined;
  const link = 'linkId' in draft ? inventory.links.find(({ id }) => id === draft.linkId) : undefined;
  return { asset, component, link };
}

function targetAvailable(draft: Draft, { asset, component, link }: ReturnType<typeof draftItems>) {
  if ('assetId' in draft && (!asset || asset.retired_at)) return false;
  if ('componentId' in draft && (!component || component.retired_at)) return false;
  return !('linkId' in draft) || Boolean(link && !link.ended_at);
}

function currentTarget(items: ReturnType<typeof draftItems>, inventory: Inventory) {
  const { asset, component, link } = items;
  if (link) return endpointName(inventory, link.a) + ' ↔ ' + endpointName(inventory, link.b);
  if (component && asset) {
    const bank = asset.components.find(({ id }) => id === component.bank_id);
    return asset.name + ' / ' + component.label + (bank ? ' · Bank ' + bank.label : '');
  }
  return asset ? asset.name + (asset.management_address ? ' · ' + asset.management_address : '') : '';
}

function latestChoices(draft: Draft, inventory: Inventory, asset?: InventoryAsset) {
  if (draft.type === 'addAsset') {
    const names = inventory.assets.filter((item) => item.kind === draft.kind && !item.retired_at)
      .map((item) => item.name);
    return names.length ? 'Existing assets of this type · ' + names.join(', ') : 'No existing assets of this type';
  }
  if (draft.type === 'addComponent' && asset) {
    const labels = asset.components.filter((item) => item.kind === draft.kind && !item.retired_at)
      .map((item) => item.label);
    return labels.length ? 'Existing components of this type · ' + labels.join(', ') : 'No existing components of this type';
  }
  return '';
}

type ItemField = 'name' | 'management_address' | 'label' | 'bank_id';

function fieldConflict(label: string, draft: string | undefined, opened: string | null | undefined,
  current: string, display = current) {
  if (draft === undefined || draft.trim() === current || (opened ?? '') === current) return null;
  return `${label} changed to ${display || 'blank'}`;
}

function ItemForm({ draft, formId, opened, inventory, submit, feedback }: {
  draft: Draft;
  formId: string;
  opened: Inventory;
  inventory: Inventory;
  submit: (mutation: Mutation) => void;
  feedback: FieldFeedback;
}) {
  const original = draftItems(draft, opened);
  const { asset: activeAsset, component: activeComponent } = draftItems(draft, inventory);
  const [edits, setEdits] = useState<Partial<Record<ItemField, string>>>({});
  const [error, setError] = useState('');
  const outlet = draft.type === 'addComponent' ? draft.kind === 'outlet' : activeComponent?.kind === 'outlet';
  const banks = activeAsset?.components.filter(({ kind, retired_at }) => kind === 'bank' && !retired_at) ?? [];
  const latestName = activeAsset?.name ?? '';
  const latestAddress = activeAsset?.management_address ?? '';
  const latestLabel = activeComponent?.label ?? '';
  const latestBank = activeComponent?.bank_id ?? '';
  const bankId = edits.bank_id ?? latestBank;
  const latestBankLabel = banks.find(({ id }) => id === latestBank)?.label ?? latestBank;
  const conflicts = [
    fieldConflict('Name', edits.name, original.asset?.name, latestName),
    fieldConflict('Management address', edits.management_address, original.asset?.management_address, latestAddress),
    fieldConflict('Label', edits.label, original.component?.label, latestLabel),
    fieldConflict('Bank', edits.bank_id, original.component?.bank_id, latestBank, latestBankLabel),
  ].filter((change) => change !== null);

  function editField(field: ItemField, value: string, latest: string) {
    setEdits((previous) => ({ ...previous, [field]: value === latest ? undefined : value }));
    setError('');
    feedback.clear(field);
  }

  if (draft.type === 'addLink' || draft.type === 'replaceLink') {
    return <LinkForm formId={formId} inventory={inventory} initialLink={original.link} submit={submit} feedback={feedback}
      initialKind={draft.type === 'addLink' ? draft.kind : undefined}
      endpoint={draft.type === 'addLink' ? draft.endpoint : undefined}
      linkId={draft.type === 'replaceLink' ? draft.linkId : undefined} />;
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    if (conflicts.length && !fields.has('overwrite')) return;
    switch (draft.type) {
      case 'addAsset':
      case 'editAsset': {
        const name = String(fields.get('name')).trim();
        const address = String(fields.get('address')).trim();
        if (!name) {
          setError('Enter an asset name');
          return;
        }
        if (draft.type === 'addAsset') {
          submit({ operation: 'addAsset', body: { kind: draft.kind, name, management_address: address || null } });
        } else {
          const body = {
            ...(name !== latestName && { name }),
            ...(address !== latestAddress && { management_address: address || null }),
          };
          if (!Object.keys(body).length) {
            setError('No changes to save');
            return;
          }
          submit({ operation: 'editAsset', assetId: draft.assetId, body });
        }
        break;
      }
      case 'addComponent':
      case 'editComponent': {
        const label = String(fields.get('label')).trim();
        if (!label || (outlet && !banks.some(({ id }) => id === bankId))) {
          setError('Enter a label and select an available bank for an outlet');
          return;
        }
        if (draft.type === 'addComponent') {
          const body = { kind: draft.kind, label, ...(outlet && { bank_id: bankId }) };
          submit({ operation: 'addComponent', assetId: draft.assetId, body });
        } else {
          const body = {
            ...(label !== latestLabel && { label }),
            ...(outlet && bankId !== latestBank && { bank_id: bankId }),
          };
          if (!Object.keys(body).length) {
            setError('No changes to save');
            return;
          }
          submit({ operation: 'editComponent', assetId: draft.assetId, componentId: draft.componentId, body });
        }
        break;
      }
      case 'retireAsset':
        submit({ operation: 'editAsset', assetId: draft.assetId, body: { retire: true } });
        break;
      case 'retireComponent':
        submit({ operation: 'editComponent', assetId: draft.assetId, componentId: draft.componentId, body: { retire: true } });
        break;
      case 'endLink':
        submit({ operation: 'editLink', linkId: draft.linkId, body: { end: true } });
        break;
    }
  }

  return (
    <form id={formId} className="entry-form" onSubmit={onSubmit}>
      {error && <Notice tone="neg">{error}</Notice>}
      {conflicts.length > 0 && <>
        <Notice tone="warn">{conflicts.join('. ')} while this draft was open.</Notice>
        <Checkbox key={`${inventory.revision}:${conflicts.join('|')}`} name="overwrite"
          label="Overwrite these fields" required />
      </>}
      {(draft.type === 'addAsset' || draft.type === 'editAsset') && <>
        <Field name="name" label="Name" required maxLength={120} value={edits.name ?? latestName} error={feedback.message('name')}
          onChange={(event) => editField('name', event.currentTarget.value, latestName)} />
        <Field name="address" label="Management address" value={edits.management_address ?? latestAddress}
          error={feedback.message('management_address')}
          onChange={(event) => editField('management_address', event.currentTarget.value, latestAddress)} />
      </>}
      {(draft.type === 'addComponent' || draft.type === 'editComponent') && <>
        <Field name="label" label="Label" required maxLength={120} value={edits.label ?? latestLabel} error={feedback.message('label')}
          onChange={(event) => editField('label', event.currentTarget.value, latestLabel)} />
        {outlet && <Choice label="Bank" value={bankId} error={feedback.message('bank_id')}
          onChange={(value) => editField('bank_id', value, latestBank)}
          options={banks.map(({ id, label }) => ({ value: id, label }))} />}
      </>}
      {draft.type === 'retireAsset' && <p>Retiring this asset also ends its active links.</p>}
      {draft.type === 'retireComponent' && <p>Retiring this component also ends its active links.</p>}
      {draft.type === 'endLink' && <p>The link will move to ended link history.</p>}
    </form>
  );
}

export function DraftDialog({ draft, opener, focusFallback, cancel, saved }: {
  draft: Draft;
  opener: HTMLButtonElement;
  focusFallback: () => void;
  cancel: () => void;
  saved: () => void;
}) {
  const { session, expire } = useSession();
  const [snapshots, setSnapshots] = useState<{ opened: Snapshot; current: Snapshot }>();
  const [attempt, setAttempt] = useState(0);
  const [refreshing, setRefreshing] = useState(true);
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const [error, setError] = useState('');
  const [fields, setFields] = useState<ValidationField[]>([]);
  const openerRemoved = useRef(false);
  const formId = useId();

  useEffect(() => {
    const controller = new AbortController();
    void readInventory(expire, controller.signal).then((snapshot) => {
      if (!snapshot || controller.signal.aborted) return;
      setSnapshots((previous) => ({ opened: previous?.opened ?? snapshot, current: snapshot }));
      setStale(false);
    }).catch(() => {
      if (!controller.signal.aborted) setError('Could not load inventory for review');
    }).finally(() => {
      if (!controller.signal.aborted) setRefreshing(false);
    });
    return () => controller.abort();
  }, [expire, attempt]);

  function refresh() {
    setError('');
    setFields([]);
    setRefreshing(true);
    setAttempt((previous) => previous + 1);
  }

  const current = snapshots?.current;
  const items = current && draftItems(draft, current.inventory);
  const available = Boolean(items && targetAvailable(draft, items));
  const target = current && items && currentTarget(items, current.inventory);
  const choices = attempt > 0 && current && latestChoices(draft, current.inventory, items?.asset);
  const destructive = draft.type === 'retireAsset' || draft.type === 'retireComponent' || draft.type === 'endLink';

  async function submit(mutation: Mutation) {
    if (!current || !available || refreshing || busy || stale) return;
    setError('');
    setFields([]);
    setBusy(true);
    try {
      if (!await writeInventory(expire, mutation, current.etag, session.csrf_token)) return;
      openerRemoved.current = destructive || (mutation.operation === 'editComponent' && 'bank_id' in mutation.body);
      saved();
    } catch (failure: unknown) {
      setStale(failure instanceof InventoryError && failure.status === 412);
      setError(failure instanceof InventoryError ? failure.message : 'Could not save inventory');
      if (failure instanceof InventoryError) setFields(failure.fields);
    } finally {
      setBusy(false);
    }
  }

  function returnFocus() {
    if (!openerRemoved.current && opener.isConnected) {
      opener.focus();
      if (document.activeElement === opener) return;
    }
    focusFallback();
  }

  const feedback: FieldFeedback = {
    message: (field) => fields.includes(field) ? validationMessages[field] : undefined,
    clear: (...changed) => setFields((previous) => previous.filter((field) => !changed.includes(field))),
  };
  const title = draftTitle(draft);
  return (
    <Dialog open title={title} opener={opener} returnFocus={returnFocus}
      onOpenChange={(open) => { if (!open && !busy) cancel(); }}
      footer={<>
        <Button variant="ghost" onClick={cancel} disabled={busy}>Cancel</Button>
        <Button type="submit" form={formId} variant={destructive ? 'destructive' : 'default'}
          loading={busy} disabled={!available || stale || refreshing}>{destructive ? title : 'Save'}</Button>
      </>}>
      <div className="entry-form">
        {error && <Notice tone="neg" action={(stale || !current)
          && <Button onClick={refresh} disabled={refreshing}>Refresh and review</Button>}>{error}</Notice>}
        {refreshing && <Spinner aria-label="Loading inventory" />}
        {snapshots && items && <>
          <p className="draft-revision">
            Inventory revision {snapshots.current.inventory.revision}
            {attempt > 0 && ' · Review the latest inventory before saving your draft'}
          </p>
          {target && <p>{target}</p>}
          {choices && <p>{choices}</p>}
          {!available && <Notice tone="neg">This item is no longer available for editing</Notice>}
          <ItemForm draft={draft} formId={formId} opened={snapshots.opened.inventory} feedback={feedback}
            inventory={snapshots.current.inventory} submit={(mutation) => { void submit(mutation); }} />
        </>}
      </div>
    </Dialog>
  );
}
