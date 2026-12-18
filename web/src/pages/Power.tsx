import { DataTable } from '@/components/ui/data-table';
import { Panel } from '@/components/ui/panel';
import { type Schema, useRead } from '../api';
import { EditInventoryButton, InventoryTools, type OpenDraft } from '../inventory/InventoryTools';
import { LinkCell, ObservedState, ReadPage, SourceDetails, amount, assetAnchor } from './shared';

export function PowerStrips({ pdus, historical, fromNode = false, open }: {
  pdus: Schema['PduView'][];
  historical: boolean;
  fromNode?: boolean;
  open?: OpenDraft;
}) {
  if (!pdus.length) return <Panel><p>{fromNode ? 'No verified PSU feeds' : 'No PDUs'}</p></Panel>;
  return pdus.map((device) => (
    <Panel key={device.asset.id} title={device.asset.name}
      actions={open && <EditInventoryButton asset={device.asset} open={open} />}>
      <SourceDetails source={device.observation} historical={historical} />
      {!device.banks.length && <p>No banks</p>}
      {device.banks.map((bank) => (
        <DataTable key={bank.id} caption={'Bank ' + bank.label} empty="No outlets">
          <DataTable.Head>
            <DataTable.Cell>Outlet</DataTable.Cell>
            <DataTable.Cell>Outlet state</DataTable.Cell>
            <DataTable.Cell>Verified feed</DataTable.Cell>
            {open && <DataTable.Cell>Actions</DataTable.Cell>}
          </DataTable.Head>
          {bank.outlets.map((outlet) => (
            <DataTable.Row key={outlet.id}>
              <DataTable.Cell><span id={assetAnchor(device.asset.id, outlet.id)}>{outlet.label}</span></DataTable.Cell>
              <DataTable.Cell>
                <ObservedState text={amount(outlet.energized)} observed={outlet.energized.value !== null}
                  source={pdus[0].observation} historical={historical} />
              </DataTable.Cell>
              <DataTable.Cell><LinkCell link={outlet.link} fromNode={fromNode} /></DataTable.Cell>
              {open && <DataTable.Cell><EditInventoryButton asset={device.asset} component={outlet} open={open} /></DataTable.Cell>}
            </DataTable.Row>
          ))}
        </DataTable>
      ))}
    </Panel>
  ));
}

function Ups({ devices, open }: { devices: Schema['UpsView'][]; open?: OpenDraft }) {
  if (!devices.length) return <Panel><p>No UPS units</p></Panel>;
  return devices.map((device) => (
    <Panel key={device.asset.id} title={device.asset.name}
      actions={open && <EditInventoryButton asset={device.asset} open={open} />}>
      <SourceDetails source={device.observation} />
      <dl className="facts">
        <div><dt>State</dt><dd>{amount(device.state).replaceAll('_', ' ')}</dd></div>
        <div><dt>Charge</dt><dd>{amount(device.charge)}</dd></div>
        <div><dt>Load</dt><dd>{amount(device.load)}</dd></div>
        <div><dt>Runtime</dt><dd>{amount(device.runtime)}</dd></div>
      </dl>
    </Panel>
  ));
}

export function Power() {
  const page = useRead('/api/v1/power');
  return (
    <ReadPage title="Power" site={page.data?.site} loading={page.pending} error={page.error} retry={page.retry}>
      <InventoryTools kinds={['pdu', 'ups']} linkKind="power_feed" onSaved={page.retry}>
        {(open) => page.data && <><Ups devices={page.data.ups} open={open} />
          <PowerStrips pdus={page.data.pdus} historical={page.historical} open={open} /></>}
      </InventoryTools>
    </ReadPage>
  );
}
