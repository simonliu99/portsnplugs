import { AppButton as Button } from '@/components/ui/app-button';
import { AppDialog } from '@/components/ui/app-dialog';
import { CenteredPage } from '@/components/ui/centered-page';
import { FormField as Field } from '@/components/ui/form-field';
import { Notice } from '@/components/ui/notice';
import { Panel } from '@/components/ui/panel';
import { Spinner } from '@/components/ui/spinner';
import { createContext, useCallback, useContext, useEffect, useId, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';

import type { Schema } from './api';

type Session = Schema['SessionView'];
type AuthState =
  | { pending: true }
  | { pending: false; session?: Session; setup?: boolean; notice?: string; error?: string };

const SessionContext = createContext<{ session: Session; expire: (notice?: string) => void } | null>(null);

export function useSession() {
  const value = useContext(SessionContext);
  if (!value) throw new Error('A signed-in session is required');
  return value;
}

const SIGN_IN_REJECTED = 'Could not sign in. Check your credentials and try again.';
const SIGN_IN_FAILURES: Partial<Record<number, string>> = {
  429: 'Too many sign-in attempts. Wait a minute and try again.',
  503: 'Sign-in is unavailable. Try again.',
};

function SignIn({ notice, onSignIn }: { notice?: string; onSignIn: (session: Session) => void }) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const fields = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    try {
      const bootstrap = await fetch('/auth/bootstrap', { cache: 'no-store' });
      if (!bootstrap.ok) throw new Error('Could not start sign-in. Try again.');
      const { csrf_token } = await bootstrap.json() as Schema['Bootstrap'];
      const response = await fetch('/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf_token },
        body: JSON.stringify({ username: fields.get('username'), password: fields.get('password') }),
      });
      if (!response.ok) throw new Error(SIGN_IN_FAILURES[response.status] ?? SIGN_IN_REJECTED);
      onSignIn(await response.json() as Session);
    } catch (failure: unknown) {
      setError(failure instanceof Error ? failure.message : 'Could not sign in');
    } finally {
      setBusy(false);
    }
  }

  return (
    <CenteredPage>
      <Panel title="Sign in">
        <form className="entry-form" onSubmit={signIn}>
          {notice && !error && <Notice>{notice}</Notice>}
          {error && <Notice tone="neg">{error}</Notice>}
          <Field label="Username" name="username" autoComplete="username" required />
          <Field label="Password" name="password" type="password" autoComplete="current-password" required />
          <Button type="submit" variant="default" loading={busy}>Sign in</Button>
        </form>
      </Panel>
    </CenteredPage>
  );
}

const SETUP_UNAVAILABLE = 'Setup is unavailable. Try again.';

class SetupFailure extends Error {}

// Creates the first editor account with the setup code from the container log.
function Setup({ onDone }: { onDone: (created: boolean) => void }) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const fields = new FormData(event.currentTarget);
    if (fields.get('password') !== fields.get('confirm')) {
      setError('The passwords do not match.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const bootstrap = await fetch('/auth/bootstrap', { cache: 'no-store' });
      if (!bootstrap.ok) throw new SetupFailure(SETUP_UNAVAILABLE);
      const { csrf_token } = await bootstrap.json() as Schema['Bootstrap'];
      const response = await fetch('/auth/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf_token },
        body: JSON.stringify({
          setup_code: String(fields.get('setup_code') ?? '').trim(),
          username: fields.get('username'),
          password: fields.get('password'),
        }),
      });
      if (response.status === 204 || response.status === 409) {
        onDone(response.status === 204);
        return;
      }
      const detail = await response.json().then((body: { detail?: unknown }) => body.detail, () => undefined);
      if (response.status === 403 && detail === 'Invalid setup code') {
        throw new SetupFailure('The setup code is not valid. Use the newest code in the container log.');
      }
      if (response.status === 400 && typeof detail === 'string') throw new SetupFailure(detail);
      throw new SetupFailure(SETUP_UNAVAILABLE);
    } catch (failure: unknown) {
      setError(failure instanceof SetupFailure ? failure.message : SETUP_UNAVAILABLE);
    } finally {
      setBusy(false);
    }
  }

  return (
    <CenteredPage>
      <Panel title="Set up Ports and Plugs">
        <form className="entry-form" onSubmit={submit}>
          {error && <Notice tone="neg">{error}</Notice>}
          <p>Create the first editor account. Enter the newest setup code from the container log.</p>
          <Field label="Setup code" name="setup_code" autoComplete="off" spellCheck={false} maxLength={64} mono required />
          <Field label="Username" name="username" autoComplete="username" maxLength={64} required />
          <Field label="Password" name="password" type="password" autoComplete="new-password" minLength={12} maxLength={1024} required />
          <Field label="Confirm password" name="confirm" type="password" autoComplete="new-password" maxLength={1024} required />
          <Button type="submit" variant="default" loading={busy}>Create account</Button>
        </form>
      </Panel>
    </CenteredPage>
  );
}

export function RequireSession({ children, title }: { children: ReactNode; title?: string }) {
  const [state, setState] = useState<AuthState>({ pending: true });
  const [attempt, setAttempt] = useState(0);
  const expire = useCallback((notice?: string) => setState({ pending: false, notice }), []);

  useEffect(() => {
    const controller = new AbortController();
    async function restore() {
      try {
        const response = await fetch('/auth/session', { cache: 'no-store', signal: controller.signal });
        if (response.status === 401) {
          const status = await fetch('/auth/setup', { cache: 'no-store', signal: controller.signal });
          if (!status.ok) throw new Error('Setup status unavailable');
          const { required } = await status.json() as Schema['SetupStatus'];
          if (!controller.signal.aborted) setState({ pending: false, setup: required });
          return;
        }
        if (!response.ok) throw new Error('Session unavailable');
        const session = await response.json() as Session;
        if (!controller.signal.aborted) setState({ pending: false, session });
      } catch {
        if (!controller.signal.aborted) setState({ pending: false, error: 'Could not check your session' });
      }
    }
    void restore();
    return () => controller.abort();
  }, [attempt]);

  useEffect(() => {
    let screen;
    if (!state.pending && !state.error) {
      screen = state.setup ? 'Setup' : state.session ? title : 'Sign in';
    }
    document.title = screen ? screen + ' | Ports and Plugs' : 'Ports and Plugs';
  }, [state, title]);

  if (state.pending || state.error) {
    return (
      <CenteredPage>
        <Panel>
          {state.pending ? <Spinner aria-label="Checking session" /> : (
            <Notice tone="neg" action={<Button onClick={() => {
              setState({ pending: true });
              setAttempt((current) => current + 1);
            }}>Retry</Button>}>{state.error}</Notice>
          )}
        </Panel>
      </CenteredPage>
    );
  }
  if (state.setup) {
    return <Setup onDone={(created) => setState({
      pending: false, notice: created ? 'Account created. Sign in.' : undefined,
    })} />;
  }
  if (!state.session) {
    return <SignIn notice={state.notice} onSignIn={(session) => setState({ pending: false, session })} />;
  }

  return <SessionContext.Provider value={{ session: state.session, expire }}>{children}</SessionContext.Provider>;
}

export function AccountControls() {
  const { session, expire } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [action, setAction] = useState<{ kind: 'password' | 'revoke'; opener: HTMLButtonElement }>();

  async function signOut() {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      const response = await fetch('/auth/logout', {
        method: 'POST',
        headers: { 'X-CSRF-Token': session.csrf_token },
      });
      if (!response.ok && response.status !== 401) throw new Error('Logout failed');
      expire();
    } catch {
      setError('Could not sign out. Try again.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="account-controls">
      <span>{session.username} · {session.role}</span>
      <Button size="sm" onClick={(event) => setAction({ kind: 'password', opener: event.currentTarget })}>
        Change password
      </Button>
      <Button size="sm" onClick={signOut} loading={busy}>Sign out</Button>
      <Button size="sm" onClick={(event) => setAction({ kind: 'revoke', opener: event.currentTarget })}>
        Sign out everywhere
      </Button>
      {action && <PersonalAccountDialog {...action} close={() => setAction(undefined)} />}
      {error && <Notice tone="neg">{error}</Notice>}
    </div>
  );
}

function PersonalAccountDialog({ kind, opener, close }: {
  kind: 'password' | 'revoke'; opener: HTMLButtonElement; close: () => void;
}) {
  const { session, expire } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const formId = useId();
  const isPassword = kind === 'password';
  const title = isPassword ? 'Change password' : 'Sign out everywhere';

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    if (isPassword && fields.get('new_password') !== fields.get('confirm')) {
      setError('The passwords do not match.');
      return;
    }
    const body = isPassword ? JSON.stringify({
      current_password: fields.get('current_password'), new_password: fields.get('new_password'),
    }) : undefined;
    form.reset();
    setBusy(true);
    setError('');
    try {
      const response = await fetch(isPassword ? '/api/v1/me/password' : '/api/v1/me/sessions/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token },
        body,
      });
      if (response.status === 401) expire();
      else if (response.ok) expire(isPassword ? 'Password changed. Sign in again.' : 'Signed out everywhere.');
      else if (response.status === 403 && isPassword) setError('Could not verify the current password.');
      else if (response.status === 429 && isPassword) setError('Too many password checks. Wait a minute and try again.');
      else setError(isPassword ? 'Could not change your password.' : 'Could not sign out everywhere.');
    } catch {
      setError(isPassword ? 'Could not change your password.' : 'Could not sign out everywhere.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <AppDialog open title={title} opener={opener} onOpenChange={(open) => { if (!open && !busy) close(); }} footer={<>
      <Button variant="ghost" onClick={close} disabled={busy}>Cancel</Button>
      <Button type="submit" form={formId} loading={busy}>{title}</Button>
    </>}>
      <form id={formId} className="entry-form" onSubmit={submit}>
        {error && <Notice tone="neg">{error}</Notice>}
        {isPassword ? <>
          <Field label="Current password" name="current_password" type="password" autoComplete="current-password" maxLength={1024} required />
          <Field label="New password" name="new_password" type="password" autoComplete="new-password" minLength={12} maxLength={1024} required />
          <Field label="Confirm new password" name="confirm" type="password" autoComplete="new-password" maxLength={1024} required />
        </> : <p>End every session for your account, including this one.</p>}
      </form>
    </AppDialog>
  );
}
