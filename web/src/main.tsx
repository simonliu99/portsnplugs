import { AppShell } from '@/components/ui/app-shell';
import { Activity, Boxes, ClipboardList, Network, Settings as SettingsIcon, Zap } from 'lucide-react';
import { createRoot } from 'react-dom/client';
import './index.css';
import './style.css';
import { AccountControls, RequireSession, useSession } from './auth';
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
  { label: 'Audit', href: '/audit', icon: <ClipboardList /> },
  { label: 'Settings', href: '/settings', icon: <SettingsIcon /> },
];

function App() {
  const { session } = useSession();
  const isEditor = session.role === 'editor';
  const path = window.location.pathname;
  const node = path.startsWith('/nodes/') ? path.slice('/nodes/'.length) : null;
  const active = path === '/' ? '/networking' : node ? '/nodes' : path;
  const page = node ? <NodeDetail id={node} /> : {
    '/networking': <Networking />,
    '/power': <Power />,
    '/nodes': <Nodes />,
    '/sources': <Sources />,
    '/audit': <Audit />,
    '/settings': <Settings />,
  }[active];

  return (
    <AppShell items={navigation} moreItems={isEditor ? editorNavigation : undefined} active={active}>
      <AccountControls />
      {page}
    </AppShell>
  );
}

const root = document.getElementById('root');
if (root) createRoot(root).render(<RequireSession><App /></RequireSession>);
