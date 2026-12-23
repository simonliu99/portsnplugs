import { AppDialog } from '@/components/ui/app-dialog';
import { Button } from '@/components/ui/button';
import { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import type { Schema } from '../../src/api';
import { RequireSession, useSession } from '../../src/auth';
import '../../src/index.css';
import { Switches } from '../../src/pages/Networking';
import { PowerStrips } from '../../src/pages/Power';
import { ObservationTime } from '../../src/pages/shared';
import '../../src/style.css';

const api = '/api/v1/test-operator-controls';
const storage = 'synthetic-control-fence';
const node = location.pathname.startsWith('/nodes/') ? location.pathname.slice('/nodes/'.length) : null;
const scope = location.pathname === '/networking' ? 'port' : 'outlet';

type Outcome = 'pending' | 'held' | 'verified' | 'no-send' | 'no-attempt' | 'reconciled' | 'unknown';
type Fence = { operation: string; scope: string; recovery: string };
type Preview = {
  operation: string; token: string; target: string; before: string; desired: string;
  sampled_at: string; interruption: string; recovery: string; scope: 'port' | 'outlet';
};
type View = {
  observation: {
    state: string | null; quality: 'current' | 'historical' | 'unavailable';
    sampled_at: string | null; boundary: number; sample_boundary: number | null;
  };
  operation: { outcome: Outcome; boundary: number | null } | null;
  recovery: string;
  switches: Schema['SwitchView'][];
  pdus: Schema['PduView'][];
};

function existingFence(): Fence | null {
  try {
    const raw = sessionStorage.getItem(storage);
    if (!raw) return null;
    const saved = JSON.parse(raw) as Fence;
    if ((/^[0-9a-f]{32}$/.test(saved.operation) && /^(outlet|port)$/.test(saved.scope)
        && /^[0-9a-f]{32}$/.test(saved.recovery))) return saved;
  } catch {
    sessionStorage.removeItem(storage);
    return null;
  }
  sessionStorage.removeItem(storage);
  return null;
}

function Screen() {
  const { session, expire } = useSession();
  const [fence, setFence] = useState(existingFence);
  const [view, setView] = useState<View | null>(null);
  const [draft, setDraft] = useState<Preview | null>(null);
  const [error, setError] = useState('');
  const [revision, setRevision] = useState(0);
  const opener = useRef<HTMLButtonElement>(null);
  const fenceRef = useRef(fence);
  const submitting = useRef(false);
  const lastRequest = useRef(0);

  useEffect(() => {
    const sequence = ++lastRequest.current;
    const controller = new AbortController();
    const correlation = fence?.scope === scope ? fence : null;
    const query = new URLSearchParams();
    if (node) query.set('node', node);
    if (correlation) query.set('operation', correlation.operation);
    async function read() {
      try {
        const response = await fetch(api + '/view/' + scope + '?' + query, {
          cache: 'no-store', signal: controller.signal,
        });
        if (controller.signal.aborted || sequence !== lastRequest.current || fence !== fenceRef.current) return;
        if (response.status === 401) {
          expire();
          return;
        }
        if (!response.ok) throw new Error('Synthetic observation unavailable');
        const data = await response.json() as View;
        if (controller.signal.aborted || sequence !== lastRequest.current || fence !== fenceRef.current) return;
        if (correlation && data.operation === null) {
          sessionStorage.removeItem(storage);
          fenceRef.current = null;
          setFence(null);
        }
        setError('');
        setView(data);
      } catch {
        if (!controller.signal.aborted && sequence === lastRequest.current && fence === fenceRef.current) {
          setError('Synthetic observation unavailable');
        }
      }
    }
    void read();
    return () => controller.abort();
  }, [fence, revision, expire]);

  async function requestPreview() {
    try {
      const response = await fetch(api + '/preview', {
        method: 'POST', headers: { 'X-CSRF-Token': session.csrf_token },
      });
      if (!response.ok) throw new Error();
      const offered = await response.json() as Preview;
      if (offered.scope !== scope) throw new Error();
      setDraft(offered);
    } catch {
      setError('Synthetic preview unavailable');
    }
  }

  async function confirm() {
    if (!draft || draft.scope !== scope || submitting.current) return;
    submitting.current = true;
    const pending = { operation: draft.operation, scope: draft.scope, recovery: draft.recovery };
    sessionStorage.setItem(storage, JSON.stringify(pending));
    fenceRef.current = pending;
    setFence(pending);
    setView(null);
    setDraft(null);
    try {
      await fetch(api + '/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token },
        body: JSON.stringify({ token: draft.token, operation: draft.operation }),
      });
    } finally {
      submitting.current = false;
      setRevision((current) => current + 1);
    }
  }

  const observation = view?.observation;
  const result = view?.operation;
  const pending = fence?.scope === scope;
  const closed = result?.outcome === 'verified' || result?.outcome === 'reconciled'
    || result?.outcome === 'no-send' || result?.outcome === 'no-attempt';
  const correlated = closed && result.boundary !== null && observation?.sample_boundary !== null
    && observation?.sample_boundary !== undefined && observation.sample_boundary >= result.boundary;
  const current = observation?.quality === 'current' && (!pending || correlated);
  const historical = !current && Boolean(observation?.state);
  const sourceQuality: Schema['SourceState']['quality'] = current ? 'fresh' : observation?.state ? 'stale' : 'unknown';
  function observedSource(asset: string, kind: 'pdu' | 'switch', sampledAt: string | null) {
    return {
      id: 'synthetic-' + scope, asset_id: asset, kind, mode: 'synthetic', capability: 'fixture',
      identity: current ? 'verified' : 'unknown', quality: sourceQuality, provenance: null,
      reason: null, sample_at: sampledAt, collected_at: sampledAt, last_attempt_at: sampledAt, failure: null,
    } satisfies Schema['SourceState'];
  }
  const pdus = view?.pdus.map((pdu) => pdu.asset.id === 'strip-a' && observation ? ({
    ...pdu,
    observation: observedSource(pdu.asset.id, 'pdu', observation.sampled_at),
    banks: pdu.banks.map((bank) => ({ ...bank, outlets: bank.outlets.map((outlet) => outlet.id === 'o1' ? ({
      ...outlet,
      energized: { value: observation.state === 'on' ? true : observation.state === 'off' ? false : null,
        unit: null, reason: null },
    }) : outlet) })),
  }) : pdu);
  const switches = view?.switches.map((device) => scope === 'port' && device.asset.id === 'fabric' && observation ? ({
    ...device,
    observation: observedSource(device.asset.id, 'switch', observation.sampled_at),
    ports: device.ports.map((port) => port.id === 'p3' ? ({
      ...port,
      admin_state: { value: observation.state === 'enabled' ? 'up' as const
        : observation.state === 'disabled' ? 'down' as const : null, unit: null, reason: null },
    }) : port),
  }) : device);

  return (
    <main>
      <h1>{node ? 'Node details' : scope === 'port' ? 'Networking' : 'Power'}</h1>
      <Button onClick={() => setRevision((previous) => previous + 1)}>Refresh synthetic view</Button>
      {session.role === 'editor' && scope === 'outlet' && !pending && !node &&
        <Button ref={opener} onClick={() => void requestPreview()}>Preview synthetic action</Button>}
      {error && <p role="alert">{error}</p>}
      {pending && <p role="status">{closed ? 'Outcome: ' + result.outcome : 'Outcome pending'}</p>}
      <p aria-label="Synthetic observation">
        {current ? 'Current' : historical ? 'Historical' : 'Unavailable'}
        {observation?.state && <> · {observation.state} · <ObservationTime value={observation.sampled_at} now={Date.now()} /></>}
      </p>
      {(scope === 'outlet' || node) && pdus &&
        <PowerStrips pdus={pdus} historical={historical} fromNode={Boolean(node)} />}
      {(scope === 'port' || node) && switches &&
        <Switches switches={switches} historical={historical} fromNode={Boolean(node)} />}
      {draft && opener.current && (
        <AppDialog open title="Confirm synthetic action" opener={opener.current}
          onOpenChange={(open) => { if (!open) setDraft(null); }}
          footer={<><Button onClick={() => setDraft(null)}>Cancel</Button>
            <Button onClick={() => { void confirm().catch(() => undefined); }}>Confirm</Button></>}>
          <p>{draft.target} · {draft.before} → {draft.desired}</p>
          <p>{draft.interruption} · <ObservationTime value={draft.sampled_at} now={Date.now()} /></p>
        </AppDialog>
      )}
    </main>
  );
}

const root = document.getElementById('root');
if (root) createRoot(root).render(<RequireSession title="Synthetic controls"><Screen /></RequireSession>);
