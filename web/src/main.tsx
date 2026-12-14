import { Shell, Sidebar, TabBar } from '@simonliu99/core';
import { Activity, Boxes, ClipboardList, Network, Zap } from 'lucide-react';
import { createRoot } from 'react-dom/client';
import '@simonliu99/core/css';
import './style.css';
import { AccountControls, RequireSession, useSession } from './auth';
import { Audit } from './pages/Audit';
import { Networking } from './pages/Networking';
import { NodeDetail, Nodes } from './pages/Nodes';
import { Power } from './pages/Power';
import { Sources } from './pages/Sources';

const navigation = [
  { label: 'Networking', href: '/networking', icon: <Network /> },
  { label: 'Power', href: '/power', icon: <Zap /> },
  { label: 'Nodes', href: '/nodes', icon: <Boxes /> },
  { label: 'Sources', href: '/sources', icon: <Activity /> },
];

const auditNavigation = { label: 'Audit', href: '/audit', icon: <ClipboardList /> };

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
  }[active];

  return (
    <Shell
      sidebar={(
        <Sidebar label="Ports and Plugs">
          <Sidebar.Brand name="Ports and Plugs" href="/networking" />
          <Sidebar.Nav label="Inventory">
            {navigation.map((item) => <Sidebar.Item key={item.href} {...item} current={active === item.href} />)}
            {isEditor && <Sidebar.Item {...auditNavigation} current={active === '/audit'} />}
          </Sidebar.Nav>
        </Sidebar>
      )}
      tabBar={(
        <TabBar label="Inventory">
          {navigation.map((item) => <TabBar.Item key={item.href} {...item} current={active === item.href} />)}
          {isEditor && <TabBar.More />}
        </TabBar>
      )}
    >
      <AccountControls />
      {page}
    </Shell>
  );
}

const root = document.getElementById('root');
if (root) createRoot(root).render(<RequireSession><App /></RequireSession>);
