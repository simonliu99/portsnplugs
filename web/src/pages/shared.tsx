import type { ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { DataTable } from '@/components/ui/data-table';
import { Notice } from '@/components/ui/notice';
import { PageHeader } from '@/components/ui/page-header';
import { Panel } from '@/components/ui/panel';
import type { Schema } from '../api';

const time = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'long',
  timeZone: 'UTC',
});

export function timestamp(value?: string | null) {
  return value ? time.format(new Date(value)) : 'Unknown';
}

export function amount(reading: {
  value: number | string | boolean | null;
  unit?: string | null;
  reason?: string | null;
}) {
  if (reading.value === null) return reading.reason || 'Unknown';
  if (typeof reading.value === 'boolean') return reading.value ? 'Energized' : 'De-energized';
  const value = typeof reading.value === 'number' ? reading.value.toLocaleString('en-US') : reading.value;
  return reading.unit ? [value, reading.unit].join(' ') : value;
}

export function sequence<T>(reading: { value: T[] | null; reason?: string | null }) {
  return reading.value ? reading.value.join(', ') || 'None' : reading.reason || 'Unknown';
}

export function SourceDetails({ source }: { source: Schema['SourceState'] | null }) {
  if (!source) return <p className="source-meta">No observation binding</p>;
  return (
    <div className="source-meta">
      <p>
        <strong>{source.quality}</strong> · {source.mode.replaceAll('_', ' ')}
        {source.provenance && <> · {source.provenance}</>}
        {source.identity === 'mismatch' && source.quality !== 'mismatch' && <> · <strong>Identity mismatch</strong></>}
      </p>
      <p>Sample {timestamp(source.sample_at)} · Collected {timestamp(source.collected_at)}</p>
      <p>Last attempt {timestamp(source.last_attempt_at)}</p>
      {source.reason && <p>{source.reason}</p>}
    </div>
  );
}

export function assetAnchor(id: string, component: string) {
  return [id, component].join('/');
}

export function LinkCell({ link, fromNode = false }: {
  link: Schema['VerifiedLink'] | null;
  fromNode?: boolean;
}) {
  if (!link) return <>Unmapped</>;
  const endpoint = fromNode ? link.a : link.b;
  const url = fromNode
    ? [link.kind === 'ethernet' ? '/networking#' : '/power#', assetAnchor(endpoint.asset.id, endpoint.component_id)].join('')
    : '/nodes/' + endpoint.asset.id;
  return (
    <div>
      <a href={url}>{endpoint.asset.name} / {endpoint.component_label}</a>
      <div className="link-id">{link.id}</div>
      <div className="link-proof">
        {link.imported ? 'Imported verification · ' : 'Verified by '}{link.verifier} · {link.source} · {timestamp(link.verified_at)}
        {' · Revision '}{link.revision}{link.source_revision && ' (' + link.source_revision + ')'}
      </div>
    </div>
  );
}

export function SiteMeta({ site }: { site: Schema['Site'] }) {
  return (
    <>
      <p className="wrap-anywhere">{site.name} · Revision {site.revision}</p>
      {site.description && <p className="whitespace-pre-wrap wrap-anywhere">{site.description}</p>}
    </>
  );
}

export function ReadPage({ title, site, loading, error, retry, back, children }: {
  title: string;
  site?: Schema['Site'];
  loading: boolean;
  error?: string;
  retry: () => void;
  back?: { label: string; href: string };
  children: ReactNode;
}) {
  return (
    <>
      <PageHeader
        title={title}
        back={back}
        meta={site && <SiteMeta site={site} />}
        actions={<Button onClick={retry} disabled={loading}>Refresh</Button>}
      />
      {error && <Notice tone="neg" action={<Button onClick={retry}>Retry</Button>}>{error}</Notice>}
      {loading && !site && <Panel flush><DataTable loading label={title} /></Panel>}
      {children}
    </>
  );
}
