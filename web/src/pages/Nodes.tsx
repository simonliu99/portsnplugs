import { DataTable } from '@/components/ui/data-table';
import { Panel } from '@/components/ui/panel';
import { useRead } from '../api';
import { EditInventoryButton, InventoryTools } from '../inventory/InventoryTools';
import { Switches } from './Networking';
import { PowerStrips } from './Power';
import { ReadPage, SourceDetails, amount } from './shared';

export function Nodes() {
  const page = useRead('/api/v1/nodes');
  return (
    <ReadPage title="Nodes" site={page.data?.site} loading={page.pending} error={page.error} retry={page.retry}>
      <InventoryTools kinds={['node']} onSaved={page.retry}>
        {(open) => page.data && (
          <Panel flush>
            <DataTable label="Nodes" empty="No nodes">
              <DataTable.Head>
                <DataTable.Cell>Node</DataTable.Cell>
                {open && <DataTable.Cell>Actions</DataTable.Cell>}
              </DataTable.Head>
              {page.data.nodes.map((node) => {
                const href = '/nodes/' + node.id;
                return (
                  <DataTable.Row key={node.id} href={open ? undefined : href}>
                    <DataTable.Cell>{open ? <a href={href}>{node.name}</a> : node.name}</DataTable.Cell>
                    {open && <DataTable.Cell><EditInventoryButton asset={node} open={open} /></DataTable.Cell>}
                  </DataTable.Row>
                );
              })}
            </DataTable>
          </Panel>
        )}
      </InventoryTools>
    </ReadPage>
  );
}

export function NodeDetail({ id }: { id: string }) {
  const page = useRead('/api/v1/nodes/{node_id}', id);
  const node = page.data?.node;
  return (
    <ReadPage title={node?.asset.name || 'Node'} site={page.data?.site} loading={page.pending} error={page.error}
      retry={page.retry} back={{ label: 'Nodes', href: '/nodes' }}>
      <InventoryTools kinds={['node']} assetId={id} showTools={Boolean(node)} onSaved={page.retry} />
      {node && (
        <>
          <Panel title="Metrics" actions={node.grafana_url && <a href={node.grafana_url}>Open Grafana</a>}>
            <SourceDetails source={node.observation} />
            <dl className="facts">
              <div><dt>CPU</dt><dd>{amount(node.cpu)}</dd></div>
              <div><dt>Memory used</dt><dd>{amount(node.memory)}</dd></div>
            </dl>
            {node.filesystems.value ? (
              <DataTable label="Filesystems" empty="No filesystems">
                <DataTable.Head>
                  <DataTable.Cell>Mount</DataTable.Cell>
                  <DataTable.Cell>Used bytes</DataTable.Cell>
                  <DataTable.Cell>Total bytes</DataTable.Cell>
                </DataTable.Head>
                {node.filesystems.value.map((fs) => (
                  <DataTable.Row key={fs.mount}>
                    <DataTable.Cell>{fs.mount}</DataTable.Cell>
                    <DataTable.Cell>{fs.used_bytes.toLocaleString('en-US')}</DataTable.Cell>
                    <DataTable.Cell>{fs.total_bytes.toLocaleString('en-US')}</DataTable.Cell>
                  </DataTable.Row>
                ))}
              </DataTable>
            ) : <p>Filesystems · {node.filesystems.reason}</p>}
          </Panel>
          {node.bmc && (
            <Panel title="BMC">
              <SourceDetails source={node.bmc.observation} />
              <dl className="facts">
                <div><dt>Power state</dt><dd className="capitalize">{amount(node.bmc.power).replaceAll('_', ' ')}</dd></div>
                <div>
                  <dt>{node.bmc.observation.provenance === 'IPMI 2.0' ? 'Chassis health' : 'Health'}</dt>
                  <dd className="capitalize">{amount(node.bmc.health)}</dd>
                  {node.bmc.observation.provenance === 'IPMI 2.0' && node.bmc.health.value === 'ok'
                    && <dd>No chassis fault reported</dd>}
                </div>
              </dl>
            </Panel>
          )}
          <section className="section" aria-labelledby="node-networking">
            <h2 id="node-networking">Networking</h2>
            <Switches switches={node.switches} historical={page.historical} fromNode />
          </section>
          <section className="section" aria-labelledby="node-power">
            <h2 id="node-power">Power</h2>
            <PowerStrips pdus={node.pdus} historical={page.historical} fromNode />
          </section>
        </>
      )}
    </ReadPage>
  );
}
