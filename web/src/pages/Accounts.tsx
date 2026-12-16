import { AppButton as Button } from '@/components/ui/app-button';
import { AppDialog } from '@/components/ui/app-dialog';
import { DataTable } from '@/components/ui/data-table';
import { FormField as Field } from '@/components/ui/form-field';
import { Notice } from '@/components/ui/notice';
import { PageHeader } from '@/components/ui/page-header';
import { Panel } from '@/components/ui/panel';
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { flushSync } from 'react-dom';
import { authenticatedFetch, type Schema } from '../api';
import { useSession } from '../auth';

type Account = Schema['AccountView'];
type Action = { kind: 'create' } | { kind: 'role' | 'disable' | 'reset' | 'revoke'; account: Account };
type Draft = Action & { opener: HTMLButtonElement };
type Result = { accounts?: Account[]; error?: string };

const actionLabels = {
  create: 'Create account', role: 'Change role', disable: 'Disable account',
  reset: 'Reset password', revoke: 'Sign out everywhere',
};

async function actionError(response: Response) {
  if (response.status === 409) {
    const detail = await response.json().then((body: { detail?: unknown }) => body.detail, () => undefined);
    if (detail === 'The site must keep an enabled editor') {
      return 'The site must keep an enabled editor. Enable an editor on the host or promote a second editor.';
    }
    if (detail === 'Account already exists') return 'That username is already in use.';
  }
  if (response.status === 422) return 'Check the account details and try again.';
  return 'Could not complete the account operation. Try again.';
}

function AccountDirectory() {
  const { session, expire } = useSession();
  const csrf = session.csrf_token;
  const [result, setResult] = useState<Result>({});
  const [version, setVersion] = useState(0);
  const [pending, setPending] = useState(true);
  const [draft, setDraft] = useState<Draft>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [password, setPassword] = useState<string>();
  const [resetSettled, setResetSettled] = useState(0);
  const current = useRef<Draft>(undefined);
  const removedOpener = useRef<Draft>(undefined);
  const mounted = useRef(true);
  const createButton = useRef<HTMLButtonElement>(null);
  const formId = useId();

  const close = useCallback(() => {
    current.current = undefined;
    setPassword(undefined);
    setDraft(undefined);
  }, []);

  useLayoutEffect(() => {
    mounted.current = true;
    function discardOnNavigation() {
      if (current.current) flushSync(close);
    }
    window.addEventListener('pagehide', discardOnNavigation);
    return () => {
      window.removeEventListener('pagehide', discardOnNavigation);
      mounted.current = false;
      current.current = undefined;
    };
  }, [close]);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await authenticatedFetch(expire, '/api/v1/accounts/list', {
          method: 'POST', headers: { 'X-CSRF-Token': csrf }, signal: controller.signal,
        });
        if (!response) return;
        if (!response.ok) throw new Error();
        const { accounts } = await response.json() as Schema['AccountList'];
        if (!controller.signal.aborted) setResult({ accounts });
      } catch {
        if (!controller.signal.aborted) setResult((previous) => ({ ...previous, error: 'Could not load accounts.' }));
      } finally {
        if (!controller.signal.aborted) setPending(false);
      }
    })();
    return () => controller.abort();
  }, [csrf, expire, version]);

  useEffect(() => {
    // Notify the browser test after React commits the display or discard decision.
    if (resetSettled) document.dispatchEvent(new Event('accounts:reset-settled'));
  }, [resetSettled]);

  function refresh() {
    setPending(true);
    setVersion((previous) => previous + 1);
  }

  function open(action: Action, opener: HTMLButtonElement) {
    const instance = { ...action, opener };
    current.current = instance;
    setDraft(instance);
    setBusy(false);
    setError('');
    setNotice('');
  }

  async function submit(event: FormEvent<HTMLFormElement>, instance: Draft) {
    event.preventDefault();
    if (busy || current.current !== instance) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    const isCreate = instance.kind === 'create';
    const isReset = instance.kind === 'reset';
    const path = isCreate ? '/api/v1/accounts' : `/api/v1/accounts/${instance.account.id}/${
      instance.kind === 'revoke' ? 'sessions/revoke' : instance.kind}`;
    const body = isCreate ? { username: fields.get('username'), role: fields.get('role'), password: fields.get('password') }
      : instance.kind === 'role' ? { role: instance.account.role === 'editor' ? 'viewer' : 'editor' } : undefined;
    form.reset();
    setBusy(true);
    setError('');
    try {
      const response = await fetch(path, {
        method: instance.kind === 'role' ? 'PATCH' : 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: body && JSON.stringify(body),
      });
      if (!mounted.current) return;
      if (response.status === 401) {
        close();
        expire();
        return;
      }
      if (isReset && response.ok) {
        const reset = await response.json() as Schema['PasswordReset'];
        if (current.current === instance) setPassword(reset.password);
        return;
      }
      if (!response.ok) {
        const message = await actionError(response);
        if (current.current === instance) setError(message);
        return;
      }
      if (!isCreate && instance.account.username === session.username) {
        expire(instance.kind === 'revoke' ? 'Signed out everywhere.' : 'Your account changed. Sign in again.');
        return;
      }
      if (instance.kind === 'revoke') setNotice('Sessions revoked.');
      else refresh();
      if (instance.kind === 'disable') removedOpener.current = instance;
      close();
    } catch {
      if (current.current === instance) setError('Could not complete the account operation. Try again.');
    } finally {
      if (current.current === instance) setBusy(false);
      if (isReset && mounted.current) setResetSettled((previous) => previous + 1);
    }
  }

  const actionLabel = draft && actionLabels[draft.kind];
  const target = draft && draft.kind !== 'create' ? draft.account : undefined;
  return (
    <>
      <PageHeader title="Accounts" actions={<div className="inventory-actions">
        <Button size="sm" onClick={refresh} disabled={pending}>Refresh</Button>
        <Button size="sm" ref={createButton} onClick={(event) => open({ kind: 'create' }, event.currentTarget)}>
          Create account
        </Button>
      </div>} />
      {notice && <Notice>{notice}</Notice>}
      {result.error && <Notice tone="neg">{result.error}</Notice>}
      {(pending || result.accounts) && <Panel flush>
        <DataTable label="Accounts" loading={pending}>
          {result.accounts && [
            <DataTable.Head key="head">
              <DataTable.Cell>Username</DataTable.Cell><DataTable.Cell>Role</DataTable.Cell>
              <DataTable.Cell>Status</DataTable.Cell><DataTable.Cell>Actions</DataTable.Cell>
            </DataTable.Head>,
            ...result.accounts.map((account) => <DataTable.Row key={account.id}>
              <DataTable.Cell>{account.username}</DataTable.Cell>
              <DataTable.Cell>{account.role}</DataTable.Cell>
              <DataTable.Cell>{account.recovery_pending ? 'Recovery pending' : account.enabled ? 'Enabled' : 'Disabled'}</DataTable.Cell>
              <DataTable.Cell>{account.recovery_pending ? 'Use host recovery' : <div className="inventory-actions">
                <Button size="sm" onClick={(event) => open({ kind: 'role', account }, event.currentTarget)}>Change role</Button>
                {account.enabled && <Button size="sm" onClick={(event) => open({ kind: 'disable', account }, event.currentTarget)}>Disable account</Button>}
                {account.username !== session.username && <Button size="sm" onClick={(event) => open({ kind: 'reset', account }, event.currentTarget)}>Reset password</Button>}
                <Button size="sm" onClick={(event) => open({ kind: 'revoke', account }, event.currentTarget)}>Sign out everywhere</Button>
              </div>}</DataTable.Cell>
            </DataTable.Row>),
          ]}
        </DataTable>
      </Panel>}
      {draft && <AppDialog open title={target ? `${actionLabel} for ${target.username}` : 'Create account'} opener={draft.opener}
        returnFocus={() => {
          if (removedOpener.current !== draft && draft.opener.isConnected) draft.opener.focus();
          else createButton.current?.focus();
        }}
        onOpenChange={(open) => { if (!open && (!busy || draft.kind === 'reset')) close(); }}
        footer={password ? <Button onClick={close}>Done</Button> : <>
          <Button variant="ghost" onClick={close} disabled={busy && draft.kind !== 'reset'}>Cancel</Button>
          <Button type="submit" form={formId} loading={busy}>{actionLabel}</Button>
        </>}>
        {password ? <div className="entry-form">
          <p>Share this password privately with the account holder. It is shown once.</p>
          <output className="break-all font-mono" aria-label="Generated password">{password}</output>
        </div> : <form id={formId} className="entry-form" onSubmit={(event) => { void submit(event, draft); }}>
          {error && <Notice tone="neg">{error}</Notice>}
          {draft.kind === 'create' && <>
            <Field label="Username" name="username" autoComplete="off" maxLength={64} required />
            <Field as="select" label="Role" name="role" defaultValue="viewer">
              <option value="viewer">Viewer</option><option value="editor">Editor</option>
            </Field>
            <Field label="Initial password" name="password" type="password" autoComplete="new-password" minLength={12} maxLength={1024} required />
          </>}
          {draft.kind === 'role' && <p>Change the role to {draft.account.role === 'editor' ? 'viewer' : 'editor'} and end all sessions for this account.</p>}
          {draft.kind === 'disable' && <p>Disable this account and end all its sessions. An operator can enable it on the host.</p>}
          {draft.kind === 'reset' && <p>Replace the password and end all sessions for this account.</p>}
          {draft.kind === 'revoke' && <p>End every session for this account.</p>}
        </form>}
      </AppDialog>}
    </>
  );
}

export function Accounts() {
  const { session } = useSession();
  if (session.role === 'editor') return <AccountDirectory />;
  return <><PageHeader title="Accounts" /><Notice tone="neg">Access denied. Account management requires editor access.</Notice></>;
}
