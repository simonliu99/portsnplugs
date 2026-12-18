import { DataTable } from '@/components/ui/data-table';
import { Panel } from '@/components/ui/panel';
import { type Schema, useRead } from '../api';
import { EditInventoryButton, InventoryTools, type OpenDraft } from '../inventory/InventoryTools';
import { LinkCell, ObservedState, ReadPage, SourceDetails, amount, assetAnchor, sequence } from './shared';

const adminLabels = { up: 'Up', down: 'Down', testing: 'Testing' };

export function Switches({ switches, historical, fromNode = false, open }: {
  switches: Schema['SwitchView'][];
  historical: boolean;
  fromNode?: boolean;
  open?: OpenDraft;
}) {
  if (!switches.length) return <Panel><p>{fromNode ? 'No verified Ethernet links' : 'No switches'}</p></Panel>;
  return switches.map((device) => (
    <Panel key={device.asset.id} title={device.asset.name}
      actions={open && <EditInventoryButton asset={device.asset} open={open} />}>
      <SourceDetails source={device.observation} historical={historical} />
      {!!device.lags.length && (
        <dl className="facts">
          {device.lags.map((lag) => (
            <div key={lag.id}><dt>LAG {lag.label}</dt><dd>{lag.member_ids.join(', ')}</dd></div>
          ))}
        </dl>
      )}
      <DataTable label={device.asset.name + ' ports'} empty="No ports">
        <DataTable.Head>
          <DataTable.Cell>Port</DataTable.Cell>
          <DataTable.Cell>Administrative state</DataTable.Cell>
          <DataTable.Cell>Speed</DataTable.Cell>
          <DataTable.Cell>VLANs</DataTable.Cell>
          <DataTable.Cell>Learned MACs</DataTable.Cell>
          <DataTable.Cell>Verified link</DataTable.Cell>
          {open && <DataTable.Cell>Actions</DataTable.Cell>}
        </DataTable.Head>
        {device.ports.map((port) => (
          <DataTable.Row key={port.id}>
            <DataTable.Cell><span id={assetAnchor(device.asset.id, port.id)}>{port.label}</span></DataTable.Cell>
            <DataTable.Cell>
              <ObservedState
                text={port.admin_state.value ? adminLabels[port.admin_state.value] : amount(port.admin_state)}
                observed={port.admin_state.value !== null} source={device.observation} historical={historical}
              />
            </DataTable.Cell>
            <DataTable.Cell>{amount(port.speed)}</DataTable.Cell>
            <DataTable.Cell>{sequence(port.vlans)}</DataTable.Cell>
            <DataTable.Cell>{sequence(port.macs)}</DataTable.Cell>
            <DataTable.Cell><LinkCell link={port.link} fromNode={fromNode} /></DataTable.Cell>
            {open && <DataTable.Cell><EditInventoryButton asset={device.asset} component={port} open={open} /></DataTable.Cell>}
          </DataTable.Row>
        ))}
      </DataTable>
    </Panel>
  ));
}

export function Networking() {
  const page = useRead('/api/v1/networking');
  return (
    <ReadPage title="Networking" site={page.data?.site} loading={page.pending} error={page.error} retry={page.retry}>
      <InventoryTools kinds={['switch']} linkKind="ethernet" onSaved={page.retry}>
        {(open) => page.data && <Switches switches={page.data.switches} historical={page.historical} open={open} />}
      </InventoryTools>
    </ReadPage>
  );
}
