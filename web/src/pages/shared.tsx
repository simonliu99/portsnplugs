import type { ReactNode } from 'react';
import { CircleAlert, CircleCheck, CircleHelp, Clock, ShieldX, type LucideIcon } from 'lucide-react';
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

const qualityDisplay = {
  fresh: { label: 'Fresh', icon: CircleCheck },
  stale: { label: 'Stale', icon: Clock },
  unknown: { label: 'Unknown', icon: CircleHelp },
  uncertain: { label: 'Time uncertain', icon: CircleAlert },
  mismatch: { label: 'Identity mismatch', icon: ShieldX },
} satisfies Record<Schema['SourceState']['quality'], { label: string; icon: LucideIcon }>;

export function ObservationQuality({ quality }: { quality: Schema['SourceState']['quality'] }) {
  const { label, icon: Icon } = qualityDisplay[quality];
  return (
    <span className="inline-flex items-center gap-1 align-middle font-semibold text-foreground">
      <Icon className="size-4 shrink-0" aria-hidden="true" />
      {label}
    </span>
  );
}

const relativeTime = new Intl.RelativeTimeFormat('en-US', { numeric: 'always' });

function observationAge(seconds: number) {
  if (seconds < -60) return 'Future timestamp';
  if (seconds < 60) return 'Just now';
  if (seconds < 3600) return relativeTime.format(-Math.floor(seconds / 60), 'minute');
  if (seconds < 86400) return relativeTime.format(-Math.floor(seconds / 3600), 'hour');
  return relativeTime.format(-Math.floor(seconds / 86400), 'day');
}

export function ObservationTime({ value, now }: { value?: string | null; now: number }) {
  const instant = value ? Date.parse(value) : NaN;
  if (!value || !Number.isFinite(instant)) return <>Unknown</>;
  return (
    <time dateTime={value} className="whitespace-normal">
      {observationAge((now - instant) / 1000)} · <span>{timestamp(value)}</span>
    </time>
  );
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

export function ObservedState({ text, observed, source, historical }: {
  text: string;
  observed: boolean;
  source: Schema['SourceState'] | null;
  historical: boolean;
}) {
  const instant = observed ? source?.sample_at ?? source?.collected_at : null;
  return (
    <div className="space-y-1">
      <span className="block font-medium">{text}</span>
      {source && (instant || observed || source.quality !== 'fresh') && (
        <div className="text-sm text-muted-foreground">
          {historical && <span className="block font-semibold">Historical</span>}
          {source.quality !== 'fresh' ? <ObservationQuality quality={source.quality} />
            : !historical && <span>{observed ? 'Fresh at last successful load' : 'Source fresh at last successful load'}</span>}
          {source.identity === 'mismatch' && source.quality !== 'mismatch' && (
            <strong className="block">Identity mismatch</strong>
          )}
          {instant && Number.isFinite(Date.parse(instant)) && (
            <div>
              {!observed && <span>{source.sample_at ? 'Source sample' : 'Source collection'} · </span>}
              <time dateTime={instant}>{timestamp(instant)}</time>
            </div>
          )}
          {source.reason && <span className="block">{source.reason}</span>}
        </div>
      )}
    </div>
  );
}

export function SourceDetails({ source, historical = false }: {
  source: Schema['SourceState'] | null;
  historical?: boolean;
}) {
  if (!source) return <p className="source-meta">No observation binding</p>;
  const now = Date.now();
  return (
    <div className="source-meta">
      <p>
        {historical && <strong>Historical · </strong>}
        {(!historical || source.quality !== 'fresh') && <><ObservationQuality quality={source.quality} /> · </>}
        {source.mode.replaceAll('_', ' ')}
        {source.provenance && <> · {source.provenance}</>}
        {source.identity === 'mismatch' && source.quality !== 'mismatch' && <> · <strong>Identity mismatch</strong></>}
      </p>
      <dl className="my-1 flex flex-wrap gap-x-4 gap-y-1">
        <div><dt className="font-medium">Sample</dt><dd><ObservationTime value={source.sample_at} now={now} /></dd></div>
        <div><dt className="font-medium">Collected</dt><dd><ObservationTime value={source.collected_at} now={now} /></dd></div>
        <div><dt className="font-medium">Last attempt</dt><dd><ObservationTime value={source.last_attempt_at} now={now} /></dd></div>
      </dl>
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
