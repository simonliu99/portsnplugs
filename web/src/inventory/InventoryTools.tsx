import { Button, Notice, Panel, Spinner } from '@simonliu99/core';
import { useEffect, useState } from 'react';
import { useSession } from '../auth';
import { timestamp } from '../pages/shared';
import {
  InventoryError, readInventory, type AssetKind, type Inventory, type InventoryAsset,
  type InventoryLink, type LinkKind,
} from './api';
import { assetLabels, componentKinds, componentLabels, DraftDialog, endpointName, type Draft } from './draft';

type Props = {
  kinds: AssetKind[];
  assetId?: string;
  linkKind?: LinkKind;
  onSaved: () => void;
};

function AssetTools({ asset, open }: { asset: InventoryAsset; open: (draft: Draft) => void }) {
  return (
    <li className="inventory-item">
      <div>
        <strong>{asset.name}</strong> · {assetLabels[asset.kind]}
        {asset.management_address && <> · {asset.management_address}</>}
      </div>
      <div className="inventory-actions">
        <Button size="sm" aria-label={'Edit ' + asset.name}
          onClick={() => open({ type: 'editAsset', assetId: asset.id })}>Edit</Button>
        <Button size="sm" aria-label={'Retire ' + asset.name}
          onClick={() => open({ type: 'retireAsset', assetId: asset.id })}>Retire</Button>
        {componentKinds[asset.kind].map((kind) => (
          <Button key={kind} size="sm" onClick={() => open({ type: 'addComponent', assetId: asset.id, kind })}>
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
                {bank && <> · Bank {bank.label}</>}
              </div>
              {kind !== 'lag' && <div className="inventory-actions">
                <Button size="sm" aria-label={'Edit ' + asset.name + ' / ' + component.label}
                  onClick={() => open({ type: 'editComponent', assetId: asset.id, componentId: component.id })}>Edit</Button>
                <Button size="sm" aria-label={'Retire ' + asset.name + ' / ' + component.label}
                  onClick={() => open({ type: 'retireComponent', assetId: asset.id, componentId: component.id })}>Retire</Button>
                {linkKind && <Button size="sm" aria-label={'Add link from ' + asset.name + ' / ' + component.label}
                  onClick={() => open({ type: 'addLink', kind: linkKind, endpoint: {
                    asset_id: asset.id, component_id: component.id,
                  } })}>Add link</Button>}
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
  open?: (draft: Draft) => void;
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
            <Button size="sm" onClick={() => open({ type: 'replaceLink', linkId: link.id })}>Replace link</Button>
            <Button size="sm" onClick={() => open({ type: 'endLink', linkId: link.id })}>End link</Button>
          </div>}
        </li>
      ))}
    </ul>
  );
}

function Editor({ kinds, assetId, linkKind, onSaved }: Props) {
  const { expire } = useSession();
  const [inventory, setInventory] = useState<Inventory>();
  const [draft, setDraft] = useState<Draft>();
  const [attempt, setAttempt] = useState(0);
  const [pending, setPending] = useState(true);
  const [error, setError] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    void readInventory(controller.signal).then((snapshot) => {
      if (!controller.signal.aborted) setInventory(snapshot.inventory);
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (failure instanceof InventoryError && failure.status === 401) expire();
      else setError(true);
    }).finally(() => {
      if (!controller.signal.aborted) setPending(false);
    });
    return () => controller.abort();
  }, [expire, attempt]);

  function reload() {
    setError(false);
    setPending(true);
    setAttempt((previous) => previous + 1);
  }

  function saved() {
    setDraft(undefined);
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
      <Panel title="Inventory editing" actions={<div className="inventory-actions">
        {!assetId && kinds.map((kind) => (
          <Button key={kind} onClick={() => setDraft({ type: 'addAsset', kind })}>Add {assetLabels[kind]}</Button>
        ))}
        <Button onClick={() => setDraft({ type: 'addLink', kind: linkKind })}>Add link</Button>
      </div>}>
        <div className="entry-form">
          {error && <Notice tone="neg" action={<Button onClick={reload}>Retry</Button>}>Could not load inventory</Notice>}
          {pending && <Spinner label="Loading inventory" />}
          {inventory && <>
            <details>
              <summary>Manage assets and components</summary>
              {assets.length ? (
                <ul className="inventory-list">
                  {assets.map((asset) => <AssetTools key={asset.id} asset={asset} open={setDraft} />)}
                </ul>
              ) : <p>No active assets</p>}
            </details>
            <details>
              <summary>Manage active links</summary>
              <LinkList inventory={inventory} links={links.filter((link) => !link.ended_at)} open={setDraft} />
            </details>
            <details>
              <summary>Ended link history</summary>
              <LinkList inventory={inventory} links={links.filter((link) => link.ended_at)} />
            </details>
          </>}
        </div>
      </Panel>
      {draft && <DraftDialog draft={draft} cancel={() => setDraft(undefined)} saved={saved} />}
    </>
  );
}

export function InventoryTools(props: Props) {
  const { session } = useSession();
  return session.role === 'editor' ? <Editor {...props} /> : null;
}
