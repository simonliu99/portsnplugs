import type { Schema } from '../api';

export type AssetKind = Schema['AssetDraft']['kind'];
export type ComponentKind = Schema['ComponentDraft']['kind'];
export type LinkKind = Schema['LinkDraft']['kind'];

export type Endpoint = Schema['LinkEndpoint'];
export type InventoryComponent = Schema['EditComponent'];
export type InventoryAsset = Schema['EditAsset'];
export type InventoryLink = Schema['EditLink'];
export type Inventory = Schema['InventorySnapshot'];

export type Snapshot = { inventory: Inventory; etag: string };

export type Mutation =
  | { operation: 'addAsset'; body: Schema['AssetDraft'] }
  | { operation: 'editAsset'; assetId: string; body: Schema['AssetUpdate'] | Schema['Retirement'] }
  | { operation: 'addComponent'; assetId: string; body: Schema['ComponentDraft'] }
  | { operation: 'editComponent'; assetId: string; componentId: string; body: Schema['ComponentUpdate'] | Schema['Retirement'] }
  | { operation: 'addLink'; body: Schema['LinkDraft'] }
  | { operation: 'editLink'; linkId: string; body: Schema['LinkDraft'] | Schema['EndLink'] };

const inventoryPath = '/api/v1/inventory';

export class InventoryError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
  }
}

export async function readInventory(signal?: AbortSignal): Promise<Snapshot> {
  const response = await fetch(inventoryPath, { cache: 'no-store', signal });
  if (!response.ok) throw new InventoryError(response.status, 'Could not load inventory');
  const etag = response.headers.get('ETag');
  if (!etag) throw new Error('Inventory revision is unavailable');
  const inventory = await response.json() as Inventory;
  return { inventory, etag };
}

function mutationRoute(mutation: Mutation): [method: 'POST' | 'PATCH', path: string] {
  switch (mutation.operation) {
    case 'addAsset': return ['POST', '/assets'];
    case 'editAsset': return ['PATCH', '/assets/' + encodeURIComponent(mutation.assetId)];
    case 'addComponent': return ['POST', '/assets/' + encodeURIComponent(mutation.assetId) + '/components'];
    case 'editComponent':
      return ['PATCH', '/assets/' + encodeURIComponent(mutation.assetId)
        + '/components/' + encodeURIComponent(mutation.componentId)];
    case 'addLink': return ['POST', '/links'];
    case 'editLink': return ['PATCH', '/links/' + encodeURIComponent(mutation.linkId)];
  }
}

export async function writeInventory(mutation: Mutation, etag: string, csrf: string) {
  const [method, path] = mutationRoute(mutation);
  const response = await fetch(inventoryPath + path, {
    method,
    headers: { 'Content-Type': 'application/json', 'If-Match': etag, 'X-CSRF-Token': csrf },
    body: JSON.stringify(mutation.body),
  });
  if (response.ok) return;
  const messages: Record<number, string> = {
    403: 'This session cannot edit inventory',
    404: 'The item is no longer available',
    409: 'This change conflicts with existing inventory or wiring',
    412: 'Inventory changed while this draft was open. Refresh and review before saving.',
    422: 'Check the requested values and endpoint selections',
  };
  throw new InventoryError(response.status, messages[response.status] ?? 'Could not save inventory');
}
