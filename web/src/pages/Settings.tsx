import { Button } from '@/components/ui/button';
import { FormField } from '@/components/ui/form-field';
import { Notice } from '@/components/ui/notice';
import { PageHeader } from '@/components/ui/page-header';
import { Panel } from '@/components/ui/panel';
import { useRef, useState } from 'react';
import { useRead, type Schema } from '../api';
import { useSession } from '../auth';
import { ReadPage } from './shared';

const maxFileBytes = 1024 * 1024;
const savePath = '/api/v1/site';
const importPath = '/api/v1/inventory/import';

type Draft = Schema['SiteDraft'];
type Preview = { name: string; id: string; revision: string; assets: number; links: number };
type Selection = { file: File; preview?: Preview };
type Feedback = { message: string; error?: boolean; refreshRequired?: boolean };

async function previewFile(file: File): Promise<Preview | undefined> {
  try {
    const parsed: unknown = JSON.parse(await file.text());
    if (typeof parsed !== 'object' || parsed === null) return;
    const data = parsed as Record<string, unknown>;
    if (data.schema_version !== 2 || typeof data.site_name !== 'string' || data.site_name.length > 120
      || typeof data.site_id !== 'string' || data.site_id.length > 64
      || typeof data.inventory_revision !== 'string' || data.inventory_revision.length > 120
      || !Array.isArray(data.assets) || !Array.isArray(data.links)) return;
    return {
      name: data.site_name, id: data.site_id, revision: data.inventory_revision,
      assets: data.assets.length, links: data.links.length,
    };
  } catch {
    return undefined;
  }
}

const rejected: Record<number, string> = {
  403: 'The request was refused. Check that you are signed in as an editor.',
  409: 'The export must match the site ID and profile, and the destination must be empty.',
  412: 'The inventory revision changed. Refresh and review your changes before submitting again.',
  413: 'The export file must be 1 MiB or smaller.',
  415: 'Select a web inventory export file.',
};

function EditorSettings() {
  const { session, expire } = useSession();
  const { data: site, etag, pending, error, retry } = useRead(savePath);
  const [draft, setDraft] = useState<Draft>();
  const [selection, setSelection] = useState<Selection>();
  const [previewing, setPreviewing] = useState(false);
  const [fileError, setFileError] = useState<string>();
  const [feedback, setFeedback] = useState<Feedback>();
  const [writing, setWriting] = useState(false);
  const selectionVersion = useRef(0);
  const fileInput = useRef<HTMLInputElement>(null);
  const form = draft ?? (site && { name: site.name, description: site.description });
  const busy = pending || previewing || writing;
  const blocked = busy || !etag || !!feedback?.refreshRequired;

  function refresh() {
    setFeedback(undefined);
    retry();
  }

  async function choose(file?: File) {
    const version = ++selectionVersion.current;
    setSelection(undefined);
    setFileError(undefined);
    setPreviewing(false);
    if (!file) return;
    if (file.size > maxFileBytes) {
      setFileError('The export file must be 1 MiB or smaller.');
      return;
    }
    setPreviewing(true);
    const preview = await previewFile(file);
    if (version !== selectionVersion.current) return;
    setSelection({ file, preview });
    setPreviewing(false);
  }

  async function submit(change: { draft: Draft } | { file: File }) {
    if (blocked || !etag) return;
    const importing = 'file' in change;
    setWriting(true);
    setFeedback(undefined);
    try {
      const response = await fetch(importing ? importPath : savePath, {
        method: importing ? 'POST' : 'PATCH',
        headers: {
          'Content-Type': importing ? 'application/octet-stream' : 'application/json',
          'If-Match': etag,
          'X-CSRF-Token': session.csrf_token,
        },
        body: importing ? change.file : JSON.stringify(change.draft),
      });
      if (response.status === 401) {
        expire();
        return;
      }
      if (!response.ok) {
        const invalid = importing ? 'Invalid web inventory export.' : 'Enter a valid site name and description.';
        setFeedback({
          message: response.status === 422 ? invalid : rejected[response.status] ?? 'The change could not be saved.',
          error: true,
          refreshRequired: response.status === 412 || response.status === 409,
        });
        return;
      }
      if (importing) {
        setSelection(undefined);
        if (fileInput.current) fileInput.current.value = '';
      } else {
        setDraft(undefined);
      }
      setFeedback({ message: importing ? 'Inventory imported.' : 'Site settings saved.' });
      retry();
    } catch {
      setFeedback({
        message: 'The result could not be confirmed. Refresh Settings before trying again.',
        error: true,
        refreshRequired: true,
      });
    } finally {
      setWriting(false);
    }
  }

  return (
    <ReadPage title="Settings" site={site} loading={pending || writing} error={error} retry={refresh}>
      {feedback && <Notice tone={feedback.error ? 'neg' : undefined}>{feedback.message}</Notice>}
      {!pending && !error && site && !etag && <Notice tone="neg">Could not load the site revision. Refresh to try again.</Notice>}
      {site && form && (
        <>
          <Panel title="Site details">
            <form className="grid max-w-xl gap-4" onSubmit={(event) => {
              event.preventDefault();
              void submit({ draft: form });
            }}>
              <FormField
                label="Site name" name="name" value={form.name} maxLength={120} required disabled={writing}
                onChange={(event) => setDraft({ ...form, name: event.currentTarget.value })}
              />
              <FormField
                as="textarea" label="Description" name="description" value={form.description} maxLength={500}
                disabled={writing} onChange={(event) => setDraft({ ...form, description: event.currentTarget.value })}
              />
              <Button className="justify-self-start" type="submit" disabled={blocked}>Save site details</Button>
            </form>
          </Panel>
          <Panel title="Import inventory">
            <div className="grid max-w-xl gap-4">
              <p className="text-sm text-muted-foreground">
                {site.import_available
                  ? 'Select a web inventory export up to 1 MiB. Import is available on an empty site.'
                  : 'Import is unavailable because this site already has inventory.'}
              </p>
              <FormField
                ref={fileInput} type="file" label="Inventory export" accept=".json,application/json"
                disabled={writing || !site.import_available}
                onChange={(event) => void choose(event.currentTarget.files?.[0])}
              />
              {fileError && <Notice tone="neg">{fileError}</Notice>}
              {previewing && <p role="status">Reading export preview…</p>}
              {selection && (
                <div className="grid gap-2 wrap-anywhere" aria-label="Import preview" role="group">
                  {selection.preview ? (
                    <dl className="audit-values">
                      <div><dt>Source site</dt><dd>{selection.preview.name}</dd></div>
                      <div><dt>Source site ID</dt><dd>{selection.preview.id}</dd></div>
                      <div><dt>Export revision</dt><dd>{selection.preview.revision}</dd></div>
                      <div><dt>Assets</dt><dd>{selection.preview.assets}</dd></div>
                      <div><dt>Links</dt><dd>{selection.preview.links}</dd></div>
                    </dl>
                  ) : <p>Preview unavailable. Submission will validate the file.</p>}
                  <p>Destination site <strong>{site.name}</strong></p>
                </div>
              )}
              <Button
                className="h-auto min-h-9 justify-self-start whitespace-normal wrap-anywhere"
                disabled={blocked || !site.import_available || !selection}
                onClick={() => selection && site.import_available && void submit({ file: selection.file })}
              >
                Import into {site.name}
              </Button>
            </div>
          </Panel>
        </>
      )}
    </ReadPage>
  );
}

export function Settings() {
  const { session } = useSession();
  if (session.role === 'editor') return <EditorSettings />;
  return (
    <>
      <PageHeader title="Settings" />
      <Notice tone="neg">Access denied. Settings requires editor access.</Notice>
    </>
  );
}
