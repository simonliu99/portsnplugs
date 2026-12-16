import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { Panel } from '@/components/ui/panel';
import { Spinner } from '@/components/ui/spinner';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useSession } from '../auth';
import { timestamp } from '../pages/shared';
import {
  readInventory, type AssetKind, type Inventory, type InventoryAsset,
  type InventoryLink, type LinkKind,
} from './api';
import { assetLabels, componentKinds, componentLabels, DraftDialog, endpointName, type Draft } from './draft';

type Props = {
  kinds: AssetKind[];
  assetId?: string;
  showTools?: boolean;
  linkKind?: LinkKind;
  onSaved: () => void;
  children?: (open?: OpenDraft) => ReactNode;
};

export type OpenDraft = (draft: Draft, opener: HTMLButtonElement) => void;

export function EditInventoryButton({ asset, component, open }: {
  asset: { id: string; name: string };
  component?: { id: string; label: string };
  open: OpenDraft;
}) {
  const draft: Draft = component
    ? { type: 'editComponent', assetId: asset.id, componentId: component.id }
    : { type: 'editAsset', assetId: asset.id };
  const name = component ? asset.name + ' / ' + component.label : asset.name;
  return (
    <Button size="sm" aria-label={'Edit ' + name}
      onClick={(event) => open(draft, event.currentTarget)}>Edit</Button>
  );
}

function AssetTools({ asset, open }: { asset: InventoryAsset; open: OpenDraft }) {
  return (
    <li className="inventory-item">
      <div>
        <strong>{asset.name}</strong> · {assetLabels[asset.kind]}
        {asset.management_address && <> · {asset.management_address}</>}
      </div>
      <div className="inventory-actions">
        <Button size="sm" variant="link" asChild>
          <a href={'/audit?' + new URLSearchParams({ asset_id: asset.id })}
            aria-label={'View audit history for ' + asset.name}>View audit history</a>
        </Button>
        <EditInventoryButton asset={asset} open={open} />
        <Button size="sm" aria-label={'Retire ' + asset.name}
          onClick={(event) => open({ type: 'retireAsset', assetId: asset.id }, event.currentTarget)}>Retire</Button>
        {componentKinds[asset.kind].map((kind) => (
          <Button key={kind} size="sm"
            onClick={(event) => open({ type: 'addComponent', assetId: asset.id, kind }, event.currentTarget)}>
            Add {componentLabels[kind]}
          </Button>
        ))}
      </div>
      <ul className="inventory-list inventory-components">
        {asset.components.filter((component) => !component.retired_at).map((component) => {
          const bank = asset.components.find(({ id }) => id === component.bank_id);
          const kind = component.kind;
          const linkKind = kind === 'port' || kind === 'interface' ? 'ethernet'
            : kind === 'outlet' || kind === 'psu' ? 'power_feed' : undefined;
          return (
            <li key={component.id} className="inventory-item">
              <div>
                <strong>{component.label}</strong> · {componentLabels[kind]}
                {component.device_key && component.device_key !== component.label && <> · Device ID {component.device_key}</>}
                {bank && <> · Bank {bank.label}</>}
              </div>
              {kind !== 'lag' && <div className="inventory-actions">
                <EditInventoryButton asset={asset} component={component} open={open} />
                <Button size="sm" aria-label={'Retire ' + asset.name + ' / ' + component.label}
                  onClick={(event) => open({
                    type: 'retireComponent', assetId: asset.id, componentId: component.id,
                  }, event.currentTarget)}>Retire</Button>
                {linkKind && <Button size="sm" aria-label={'Add link from ' + asset.name + ' / ' + component.label}
                  onClick={(event) => open({ type: 'addLink', kind: linkKind, endpoint: {
                    asset_id: asset.id, component_id: component.id,
                  } }, event.currentTarget)}>Add link</Button>}
              </div>}
            </li>
          );
        })}
      </ul>
    </li>
  );
}

function LinkList({ inventory, links, open }: {
  inventory: Inventory;
  links: InventoryLink[];
  open?: OpenDraft;
}) {
  if (!links.length) return <p>{open ? 'No active links' : 'No ended links'}</p>;
  return (
    <ul className="inventory-list">
      {links.map((link) => (
        <li key={link.id} className="inventory-item">
          <strong>{endpointName(inventory, link.a)} ↔ {endpointName(inventory, link.b)}</strong>
          <div className="link-id">{link.id}</div>
          <div className="link-proof">
            Verified by {link.verifier} · {link.source} · {timestamp(link.verified_at)} · Revision {link.revision}
            {link.source_revision && ' (' + link.source_revision + ')'}
            {link.ended_at && ' · Ended ' + timestamp(link.ended_at)}
          </div>
          {link.evidence_note && <div className="link-proof">{link.evidence_note}</div>}
          {open && <div className="inventory-actions">
            <Button size="sm"
              onClick={(event) => open({ type: 'replaceLink', linkId: link.id }, event.currentTarget)}>Replace link</Button>
            <Button size="sm"
              onClick={(event) => open({ type: 'endLink', linkId: link.id }, event.currentTarget)}>End link</Button>
          </div>}
        </li>
      ))}
    </ul>
  );
}

function Editor({ kinds, assetId, showTools = true, linkKind, onSaved, children }: Props) {
  const { expire } = useSession();
  const [inventory, setInventory] = useState<Inventory>();
  const [editing, setEditing] = useState<{ draft: Draft; opener: HTMLButtonElement }>();
  const [attempt, setAttempt] = useState(0);
  const [pending, setPending] = useState(true);
  const [error, setError] = useState(false);
  const [status, setStatus] = useState('');
  const focusTarget = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!showTools) return;
    const controller = new AbortController();
    void readInventory(expire, controller.signal).then((snapshot) => {
      if (snapshot && !controller.signal.aborted) setInventory(snapshot.inventory);
    }).catch(() => {
      if (!controller.signal.aborted) setError(true);
    }).finally(() => {
      if (!controller.signal.aborted) setPending(false);
    });
    return () => controller.abort();
  }, [expire, attempt, showTools]);

  function reload() {
    setError(false);
    setPending(true);
    setAttempt((previous) => previous + 1);
  }

  const open: OpenDraft = (draft, opener) => {
    setStatus('');
    setEditing({ draft, opener });
  };

  function saved() {
    setEditing(undefined);
    setStatus('Inventory saved.');
    reload();
    onSaved();
  }

  const assets = inventory?.assets.filter((asset) =>
    kinds.includes(asset.kind) && (!assetId || asset.id === assetId) && !asset.retired_at
  ) ?? [];
  const relatedIds = new Set(inventory?.assets.filter((asset) =>
    kinds.includes(asset.kind) && (!assetId || asset.id === assetId)
  ).map((asset) => asset.id));
  const links = inventory?.links.filter((link) => (!linkKind || link.kind === linkKind)
    && (relatedIds.has(link.a.asset_id) || relatedIds.has(link.b.asset_id))) ?? [];

  return (
    <>
      <div ref={focusTarget} tabIndex={-1} role="group" aria-label="Inventory save feedback">
        <div role="status" aria-atomic="true">{status}</div>
      </div>
      {showTools && <Panel title="Inventory editing" actions={<div className="inventory-actions">
        {!assetId && kinds.map((kind) => (
          <Button key={kind} onClick={(event) => open({ type: 'addAsset', kind }, event.currentTarget)}>
            Add {assetLabels[kind]}
          </Button>
        ))}
        <Button onClick={(event) => open({ type: 'addLink', kind: linkKind }, event.currentTarget)}>Add link</Button>
      </div>}>
        <div className="entry-form">
          {error && <Notice tone="neg" action={<Button onClick={reload}>Retry</Button>}>Could not load inventory</Notice>}
          {pending && <Spinner aria-label="Loading inventory" />}
          {inventory && <>
            <details>
              <summary>Manage assets and components</summary>
              {assets.length ? (
                <ul className="inventory-list">
                  {assets.map((asset) => <AssetTools key={asset.id} asset={asset} open={open} />)}
                </ul>
              ) : <p>No active assets</p>}
            </details>
            <details>
              <summary>Manage active links</summary>
              <LinkList inventory={inventory} links={links.filter((link) => !link.ended_at)} open={open} />
            </details>
            <details>
              <summary>Ended link history</summary>
              <LinkList inventory={inventory} links={links.filter((link) => link.ended_at)} />
            </details>
          </>}
        </div>
      </Panel>}
      {children?.(open)}
      {editing && <DraftDialog {...editing} focusFallback={() => focusTarget.current?.focus()}
        cancel={() => setEditing(undefined)} saved={saved} />}
    </>
  );
}

export function InventoryTools(props: Props) {
  const { session } = useSession();
  return session.role === 'editor' ? <Editor {...props} /> : props.children?.();
}
