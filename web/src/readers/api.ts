import type { Schema } from '../api';

export type ReaderSource = Schema['ReaderSourceView'];
export type ReaderSettings = Pick<Schema['SourceCreate'],
  'host' | 'port' | 'options' | 'interval_seconds' | 'timeout_seconds' | 'freshness_seconds' | 'credential'>;

const readerPath = '/api/v1/reader-sources';

const details: Record<string, string> = {
  already_enabled: 'This reader is already enabled.',
  asset_has_source: 'This asset already has a reader source.',
  asset_kind: 'Select an asset that matches this reader type.',
  asset_unavailable: 'The asset is no longer active.',
  auth_failed: 'The device refused access to its readings.',
  bmc_host_in_use: 'This IP address already has a BMC reader.',
  certificate_mismatch: 'The Redfish certificate differs from the saved fingerprint.',
  certificate_unconfirmed: 'Verify and save the Redfish certificate fingerprint first.',
  clock_uncertain: 'The device reported an uncertain reading time.',
  commissioning_write_busy: 'The hub is finishing other reader changes. Try enabling this reader again.',
  credential_missing: 'Set an SNMP community before enabling this reader.',
  credential_unavailable: 'The hub cannot read the saved credential. Enter it again. For SNMPv3, check the key file first.',
  duplicate_label: 'Rename or retire the duplicate outlet labels, then enable the reader again.',
  identity_in_use: 'Another reader source is bound to this device identity.',
  identity_mismatch: 'The device did not report the expected identity.',
  identity_unconfirmed: 'Discover and confirm the device identity before enabling this reader.',
  invalid_reply: 'The device returned an invalid reply.',
  not_enabled: 'This reader is already disabled.',
  read_in_flight: 'A read is already in progress for this source. Try again when it finishes.',
  reader_error: 'The device read failed.',
  refused: 'The device refused the read.',
  site_file_asset: 'This asset already has a source configured by the site file.',
  source_limit: 'This site has reached its reader source limit.',
  target_refused: 'Enter an allowed IP address for the reader.',
  timeout: 'The device did not respond before the read timed out.',
  too_large: 'The device reply exceeded the reader limit.',
  unavailable: 'The device is unavailable. Check its address and port.',
  unsupported: 'This device did not report either supported Sentry MIB.',
};

const bmcDetails: Record<string, string> = {
  credential_missing: 'Set a username and password for the BMC protocol before enabling this reader.',
  unsupported: 'This BMC did not report a supported Redfish system or IPMI suite.',
};

const snmpV3Details: Record<string, string> = {
  credential_missing: 'Set the SNMPv3 credentials before enabling this reader.',
  credential_required: 'Enter the username and both passphrases to change the engine ID.',
  credential_unavailable: 'The hub cannot open the saved credentials. Check the SNMPv3 key file, or enter the credentials again.',
  engine_in_use: 'Another reader source already uses this engine ID.',
  engine_time: 'The switch reported an earlier boot count or time than before. Check that it is the expected switch, then restart the hub.',
  key_unavailable: 'The hub has no usable SNMPv3 key file, so nothing was saved. Check the key file, then restart the hub.',
  timeout: 'No valid reply arrived in time. Check connectivity, the engine ID, the username and both passphrases.',
};

const adapterDetails: Partial<Record<Schema['SourceCreate']['adapter'], Record<string, string>>> = {
  bmc: bmcDetails,
  'snmp-switch-v3': snmpV3Details,
};

const statuses: Record<number, string> = {
  403: 'This session cannot manage reader sources.',
  404: 'The reader source or its asset is no longer available.',
  409: 'The reader source conflicts with the current configuration. Refresh Sources and try again.',
  412: 'Reader source changed while this dialog was open. Review the latest settings before retrying.',
  422: 'Check the reader settings. Freshness must cover at least two read intervals.',
  502: 'The device read failed.',
};

export class ReaderError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
  }
}

async function requireOk(response: Response, fallback: string, adapter?: Schema['SourceCreate']['adapter']) {
  if (response.ok) return;
  const detail = await response.json().then((body: { detail?: unknown }) => body.detail, () => undefined);
  const table = { ...details, ...(adapter && adapterDetails[adapter]) };
  const message = typeof detail === 'string' && Object.hasOwn(table, detail) ? table[detail] : undefined;
  throw new ReaderError(response.status, message ?? statuses[response.status] ?? fallback);
}

export async function readReaderSources(signal: AbortSignal): Promise<ReaderSource[] | null> {
  const response = await fetch(readerPath, { cache: 'no-store', signal });
  if (response.status === 409) return null;
  await requireOk(response, 'Could not load reader sources.');
  const { sources } = await response.json() as Schema['ReaderSources'];
  return sources;
}

type ReaderMutation =
  | { action: 'create'; body: Schema['SourceCreate'] }
  | { action: 'edit'; source: ReaderSource; body: Schema['SourceUpdate'] }
  | { action: 'enable'; source: ReaderSource; identity?: string }
  | { action: 'disable' | 'delete'; source: ReaderSource };

function sourcePath(source: ReaderSource) {
  return readerPath + '/' + encodeURIComponent(source.id);
}

export async function discoverReader(source: ReaderSource, csrf: string): Promise<Schema['DiscoverResult']> {
  const response = await fetch(sourcePath(source) + '/discover', {
    method: 'POST',
    headers: { 'X-CSRF-Token': csrf },
  });
  await requireOk(response, 'Could not discover the device.', source.adapter);
  return await response.json() as Schema['DiscoverResult'];
}

export async function writeReader(mutation: ReaderMutation, csrf: string) {
  const headers = new Headers({ 'X-CSRF-Token': csrf });
  let method = 'POST';
  let body: Schema['SourceUpdate'] | Schema['EnableRequest'] | undefined;
  let path = mutation.action === 'create' ? readerPath : sourcePath(mutation.source);
  switch (mutation.action) {
    case 'create':
      body = mutation.body;
      break;
    case 'edit':
      method = 'PATCH';
      body = mutation.body;
      break;
    case 'enable':
      path += '/enable';
      if (mutation.identity !== undefined) body = { identity: mutation.identity };
      break;
    case 'disable':
      path += '/disable';
      break;
    case 'delete':
      method = 'DELETE';
      break;
  }
  if (mutation.action === 'edit' || mutation.action === 'enable') {
    headers.set('If-Match', '"reader-' + mutation.source.revision + '"');
  }
  if (body) headers.set('Content-Type', 'application/json');
  const response = await fetch(path, { method, headers, body: body && JSON.stringify(body) });
  const adapter = mutation.action === 'create' ? mutation.body.adapter : mutation.source.adapter;
  await requireOk(response, 'Could not save the reader source.', adapter);
  return mutation.action === 'enable' ? await response.json() as Schema['EnableResult'] : null;
}
