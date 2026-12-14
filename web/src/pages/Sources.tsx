import { useState } from 'react';
import { DataTable } from '@/components/ui/data-table';
import { Panel } from '@/components/ui/panel';
import { useRead } from '../api';
import { useSession } from '../auth';
import { ReaderSources } from '../readers/ReaderSources';
import { ReadPage, timestamp } from './shared';

export function Sources() {
  const page = useRead('/api/v1/sources');
  const { session } = useSession();
  const [readerRefresh, setReaderRefresh] = useState(0);

  function refresh() {
    page.retry();
    setReaderRefresh((current) => current + 1);
  }

  return (
    <ReadPage title="Sources" site={page.data?.site} loading={page.pending} error={page.error} retry={refresh}>
      {(session.role === 'editor' || session.role === 'viewer') && (
        <ReaderSources observations={page.data?.sources ?? []} refresh={readerRefresh} onChanged={refresh} />
      )}
      {page.data?.sources.length === 0 && <Panel flush><DataTable label="Sources" empty="No bound sources" /></Panel>}
      {page.data && page.data.sources.length > 0 && (
        <Panel flush>
          <DataTable label="Sources">
            <DataTable.Head>
              <DataTable.Cell>Source</DataTable.Cell>
              <DataTable.Cell>Type and mode</DataTable.Cell>
              <DataTable.Cell>Identity</DataTable.Cell>
              <DataTable.Cell>Quality</DataTable.Cell>
              <DataTable.Cell>Last attempt</DataTable.Cell>
              <DataTable.Cell>Last success</DataTable.Cell>
            </DataTable.Head>
            {page.data.sources.map((source) => (
              <DataTable.Row key={source.id}>
                <DataTable.Cell>
                  <strong>{source.id}</strong>
                  {source.provenance && <div className="link-proof">{source.provenance}</div>}
                </DataTable.Cell>
                <DataTable.Cell>{source.kind} · {source.mode.replaceAll('_', ' ')} · {source.capability}</DataTable.Cell>
                <DataTable.Cell>{source.identity}</DataTable.Cell>
                <DataTable.Cell>
                  {source.quality}
                  {source.reason && <div className="link-proof">{source.reason}</div>}
                </DataTable.Cell>
                <DataTable.Cell>{timestamp(source.last_attempt_at)}</DataTable.Cell>
                <DataTable.Cell>{timestamp(source.collected_at)}</DataTable.Cell>
              </DataTable.Row>
            ))}
          </DataTable>
        </Panel>
      )}
    </ReadPage>
  );
}
