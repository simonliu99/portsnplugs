import { AppShell } from '@/components/ui/app-shell';
import { Activity, Boxes, ClipboardList, Network, Settings as SettingsIcon, Users, Zap } from 'lucide-react';
import { createRoot } from 'react-dom/client';
import './index.css';
import './style.css';
import { AccountControls, RequireSession, useSession } from './auth';
import { Accounts } from './pages/Accounts';
import { Audit } from './pages/Audit';
import { Networking } from './pages/Networking';
import { NodeDetail, Nodes } from './pages/Nodes';
import { Power } from './pages/Power';
import { Settings } from './pages/Settings';
import { Sources } from './pages/Sources';

const navigation = [
  { label: 'Networking', href: '/networking', icon: <Network /> },
  { label: 'Power', href: '/power', icon: <Zap /> },
  { label: 'Nodes', href: '/nodes', icon: <Boxes /> },
  { label: 'Sources', href: '/sources', icon: <Activity /> },
];

const editorNavigation = [
  { label: 'Accounts', href: '/accounts', icon: <Users /> },
  { label: 'Audit', href: '/audit', icon: <ClipboardList /> },
  { label: 'Settings', href: '/settings', icon: <SettingsIcon /> },
];

const path = window.location.pathname;
const node = path.startsWith('/nodes/') ? path.slice('/nodes/'.length) : null;
const active = path === '/' ? '/networking' : node ? '/nodes' : path;
const pages = new Map([
  ['/networking', { title: 'Networking', element: <Networking /> }],
  ['/power', { title: 'Power', element: <Power /> }],
  ['/nodes', { title: 'Nodes', element: <Nodes /> }],
  ['/sources', { title: 'Sources', element: <Sources /> }],
  ['/audit', { title: 'Audit', element: <Audit /> }],
  ['/settings', { title: 'Settings', element: <Settings /> }],
  ['/accounts', { title: 'Accounts', element: <Accounts /> }],
]);
const page = node ? { title: 'Node details', element: <NodeDetail id={node} /> } : pages.get(active);

function App() {
  const { session } = useSession();
  const isEditor = session.role === 'editor';

  return (
    <AppShell items={navigation} moreItems={isEditor ? editorNavigation : undefined} active={active}>
      <AccountControls />
      {page?.element}
    </AppShell>
  );
}

const root = document.getElementById('root');
if (root) createRoot(root).render(<RequireSession title={page?.title}><App /></RequireSession>);
