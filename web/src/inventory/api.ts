import { authenticatedFetch, type Schema } from '../api';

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

export const validationMessages = {
  name: 'Enter an asset name of up to 120 characters.',
  management_address: 'Enter a management address of up to 120 characters.',
  label: 'Enter a label of up to 120 characters.',
  bank_id: 'Select an available bank.',
  kind: 'Select a link type.',
  a: 'Select the first endpoint again.',
  b: 'Select the second endpoint again.',
  evidence_note: 'Enter an evidence note of up to 1,000 characters.',
  confirmed: 'Confirm that you verified the endpoints.',
};
export type ValidationField = keyof typeof validationMessages;

export class InventoryError extends Error {
  constructor(public readonly status: number, message: string, public readonly fields: ValidationField[] = []) {
    super(message);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function validationFields(response: Response): Promise<ValidationField[]> {
  const body: unknown = await response.json().catch(() => null);
  if (!isRecord(body) || !Array.isArray(body.detail)) return [];
  const fields = new Set<ValidationField>();
  for (const issue of body.detail as unknown[]) {
    if (!isRecord(issue) || issue.type !== 'invalid_request' || issue.msg !== 'Invalid request'
      || !Array.isArray(issue.loc) || issue.loc.length !== 1 || issue.loc[0] !== 'body'
      || typeof issue.field !== 'string' || !Object.hasOwn(validationMessages, issue.field)) continue;
    fields.add(issue.field as ValidationField);
  }
  return [...fields];
}

export async function readInventory(expire: () => void, signal?: AbortSignal): Promise<Snapshot | null> {
  const response = await authenticatedFetch(expire, inventoryPath, { cache: 'no-store', signal });
  if (!response) return null;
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

export async function writeInventory(expire: () => void, mutation: Mutation, etag: string, csrf: string) {
  const [method, path] = mutationRoute(mutation);
  const response = await authenticatedFetch(expire, inventoryPath + path, {
    method,
    headers: { 'Content-Type': 'application/json', 'If-Match': etag, 'X-CSRF-Token': csrf },
    body: JSON.stringify(mutation.body),
  });
  if (!response) return null;
  if (response.status === 200 || response.status === 201) return true;
  const messages: Record<number, string> = {
    403: 'This session cannot edit inventory',
    404: 'The item is no longer available',
    409: 'This change conflicts with existing inventory or wiring',
    412: 'Inventory changed while this draft was open. Refresh and review before saving.',
    422: 'Check the requested values and endpoint selections',
  };
  const fields = response.status === 422 ? await validationFields(response) : [];
  throw new InventoryError(response.status, messages[response.status] ?? 'Could not save inventory', fields);
}
