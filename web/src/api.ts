import { useCallback, useEffect, useState } from 'react';
import type { components, paths } from './api.generated';
import { useSession } from './auth';

export type Schema = components['schemas'];

type ReadPath = '/api/v1/networking' | '/api/v1/power' | '/api/v1/nodes' | '/api/v1/nodes/{node_id}' | '/api/v1/sources' | '/api/v1/site';
type ReadResponse<P extends ReadPath> = paths[P]['get']['responses'][200]['content']['application/json'];
type ReadState<T> = { data?: T; etag?: string; error?: string; pending: boolean };

export async function authenticatedFetch(expire: () => void, url: string, options: RequestInit) {
  const response = await fetch(url, options);
  if (options.signal?.aborted) return null;
  if (response.status === 401) {
    expire();
    return null;
  }
  return response;
}

export function useRead<P extends ReadPath>(path: P, nodeId?: string) {
  const { expire } = useSession();
  const [state, setState] = useState<ReadState<ReadResponse<P>>>({ pending: true });
  const [version, setVersion] = useState(0);
  const retry = useCallback(() => {
    setState((current) => ({ data: current.data, pending: true }));
    setVersion((current) => current + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    setState((current) => ({ data: current.data, pending: true }));

    async function request() {
      try {
        const url = nodeId ? path.replace('{node_id}', encodeURIComponent(nodeId)) : path;
        const response = await authenticatedFetch(expire, url, { cache: 'no-store', signal: controller.signal });
        if (!response) return;
        if (response.status === 404) {
          if (!controller.signal.aborted) setState({ error: 'Node not found', pending: false });
          return;
        }
        if (!response.ok) throw new Error('Could not load data');
        const data = (await response.json()) as ReadResponse<P>;
        if (!controller.signal.aborted) {
          setState({ data, etag: response.headers.get('ETag') ?? undefined, pending: false });
        }
      } catch (error: unknown) {
        if (!controller.signal.aborted) {
          setState((current) => ({
            data: current.data,
            error: error instanceof Error ? error.message : 'Could not load data',
            pending: false,
          }));
        }
      }
    }
    void request();
    return () => controller.abort();
  }, [path, nodeId, version, expire]);

  return { ...state, retry, historical: state.pending || Boolean(state.error) };
}
