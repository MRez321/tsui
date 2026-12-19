/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BookOpen,
  FileText,
  FolderKanban,
  Globe,
  ListChecks,
  ListFilter,
  LogOut,
  Menu,
  Scale,
  Settings,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Users,
  X,
} from 'lucide-react';
import { api } from './api/threatSentinelApi';
import { createDemoTransport } from './data/demoAdapter';
import { AuthView, SessionUser } from './components/AuthView';
import { OverviewView } from './components/OverviewView';
import { EventsView } from './components/EventsView';
import { ClientsView } from './components/ClientsView';
import { AlertsView } from './components/AlertsView';
import { IncidentsView } from './components/IncidentsView';
import { DomainsView, ThreatIntelView } from './components/DomainsThreatIntelView';
import { ManagedListsView } from './components/ManagedListsView';
import { DynamicListsView } from './components/DynamicListsView';
import { RulesView } from './components/RulesView';
import { ScoringView } from './components/ScoringView';
import { ActionsView, WhitelistView } from './components/WhitelistActionsView';
import { SettingsView, UsersView } from './components/AdminSettingsView';
import { ApiExplorerView } from './components/ApiExplorerView';
import { ToastMessage, ToastStack } from './components/UiPrimitives';

// Attach deterministic sandbox transport so Demo mode works seamlessly offline
api.setDemoTransport(createDemoTransport());

type ViewKey =
  | 'overview'
  | 'events'
  | 'clients'
  | 'alerts'
  | 'incidents'
  | 'domains'
  | 'threat-intel'
  | 'managed-lists'
  | 'dynamic-lists'
  | 'rules'
  | 'scoring'
  | 'actions'
  | 'whitelist'
  | 'settings'
  | 'users'
  | 'api-explorer';

const NAV_GROUPS: Array<{
  label: string;
  items: Array<{ id: ViewKey; label: string; icon: React.ComponentType<any> }>;
}> = [
  {
    label: 'Investigation',
    items: [
      { id: 'overview', label: 'Overview', icon: Activity },
      { id: 'events', label: 'DNS events', icon: FileText },
      { id: 'clients', label: 'Clients', icon: Users },
      { id: 'alerts', label: 'Alerts', icon: AlertTriangle },
      { id: 'incidents', label: 'Incidents', icon: FolderKanban },
    ],
  },
  {
    label: 'Intelligence',
    items: [
      { id: 'domains', label: 'Domains', icon: Globe },
      { id: 'threat-intel', label: 'Threat intel', icon: BookOpen },
      { id: 'managed-lists', label: 'Managed lists', icon: ListChecks },
      { id: 'dynamic-lists', label: 'Dynamic lists', icon: ListFilter },
    ],
  },
  {
    label: 'Policy & response',
    items: [
      { id: 'rules', label: 'Detection rules', icon: SlidersHorizontal },
      { id: 'scoring', label: 'Scoring', icon: Scale },
      { id: 'actions', label: 'Response actions', icon: Shield },
      { id: 'whitelist', label: 'Whitelist', icon: ShieldCheck },
    ],
  },
  {
    label: 'Administration',
    items: [
      { id: 'settings', label: 'Settings', icon: Settings },
      { id: 'users', label: 'Users', icon: Users },
      { id: 'api-explorer', label: 'API explorer', icon: Terminal },
    ],
  },
];

const VIEW_LABELS: Record<ViewKey, string> = {
  overview: 'Overview',
  events: 'DNS events',
  clients: 'Clients',
  alerts: 'Alerts',
  incidents: 'Incidents',
  domains: 'Domains',
  'threat-intel': 'Threat intelligence',
  'managed-lists': 'Managed lists',
  'dynamic-lists': 'Dynamic lists',
  rules: 'Detection rules',
  scoring: 'Scoring configuration',
  actions: 'Response actions',
  whitelist: 'Whitelist',
  settings: 'Baseline settings',
  users: 'Users',
  'api-explorer': 'API explorer',
};

export default function App() {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [mode, setMode] = useState<'live' | 'demo'>(api.getMode());
  const [checkingSession, setCheckingSession] = useState(true);
  const [activeView, setActiveView] = useState<ViewKey>('overview');
  const [selectedClientId, setSelectedClientId] = useState<string | null>(null);
  const [domainFilter, setDomainFilter] = useState('');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const notify = useCallback((tone: 'ok' | 'error', title: string, description?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [...prev.slice(-3), { id, tone, title, description }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  useEffect(() => {
    api.setUnauthorizedHandler(() => {
      setUser(null);
      notify('error', 'Session expired', 'Please sign in again to continue.');
    });

    async function init() {
      const params = new URLSearchParams(window.location.search);
      if (params.get('autostart') === '1') {
        api.setMode('demo');
        setMode('demo');
        try {
          const data = await api.auth.login({ username: 'admin', password: 'DemoAdminPass123!' });
          setUser({
            user_id: data.user_id,
            username: data.username,
            role: data.role,
            active: Boolean(data.active),
          });
          setCheckingSession(false);
          return;
        } catch {
          // fall through to auth screen
        }
      }

      if (api.getMode() === 'live') {
        try {
          const session = await api.auth.getSession();
          setUser({
            user_id: session.user_id,
            username: session.username,
            role: session.role,
            active: Boolean(session.active),
          });
        } catch {
          setUser(null);
        }
      }
      setCheckingSession(false);
    }

    init();
  }, [notify]);

  function navigateTo(view: string) {
    setActiveView(view as ViewKey);
    if (view !== 'clients') setSelectedClientId(null);
    if (view !== 'events') setDomainFilter('');
    setSidebarOpen(false);
  }

  function handleSelectClient(clientId: string) {
    setSelectedClientId(clientId);
    setActiveView('clients');
    setSidebarOpen(false);
  }

  function handleInspectDomainEvents(domain: string) {
    setDomainFilter(domain);
    setActiveView('events');
    setSidebarOpen(false);
  }

  async function handleLogout() {
    try {
      await api.auth.logout();
    } catch {
      // clear client session state regardless
    }
    setUser(null);
    setActiveView('overview');
    setSelectedClientId(null);
  }

  if (checkingSession) {
    return (
      <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)' }}>
        Checking session…
      </div>
    );
  }

  if (!user) {
    return (
      <>
        <AuthView
          onAuthenticated={(u, nextMode) => {
            setUser(u);
            setMode(nextMode);
            setActiveView('overview');
            notify('ok', `Signed in as ${u.username}`, nextMode === 'demo' ? 'Running in interactive demo sandbox mode.' : 'Connected to live Threat-Sentinel API.');
          }}
        />
        <ToastStack toasts={toasts} onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))} />
      </>
    );
  }

  return (
    <div className="app-shell">
      <div
        className={`sidebar-overlay${sidebarOpen ? ' open' : ''}`}
        onClick={() => setSidebarOpen(false)}
        aria-hidden="true"
      />

      <aside className={`sidebar${sidebarOpen ? ' open' : ''}`} aria-label="Primary navigation">
        <div className="sidebar-brand">
          <div className="brand-mark">
            <span className="brand-glyph" aria-hidden="true">
              <Shield size={14} />
            </span>
            <span>Threat-Sentinel</span>
          </div>
          {sidebarOpen && (
            <button type="button" className="icon-btn" onClick={() => setSidebarOpen(false)} aria-label="Close navigation menu">
              <X size={18} />
            </button>
          )}
        </div>

        <nav className="sidebar-scroll">
          {NAV_GROUPS.map((group) => (
            <div key={group.label} className="nav-group">
              <div className="nav-group-label">{group.label}</div>
              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`nav-item${isActive ? ' active' : ''}`}
                    aria-current={isActive ? 'page' : undefined}
                    onClick={() => navigateTo(item.id)}
                  >
                    <Icon size={16} className="nav-item-icon" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="account-row">
            <div className="account-info">
              <div className="account-name">{user.username}</div>
              <div className="account-role" style={{ textTransform: 'capitalize' }}>
                {user.role} · {mode === 'demo' ? 'Demo mode' : 'Live API'}
              </div>
            </div>
            <button type="button" className="icon-btn" onClick={handleLogout} aria-label="Sign out" title="Sign out">
              <LogOut size={16} />
            </button>
          </div>
        </div>
      </aside>

      <div className="main-column">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-btn"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu size={18} />
            </button>
            <div className="breadcrumb">
              <span>Threat-Sentinel</span>
              <span aria-hidden="true">/</span>
              <span className="breadcrumb-current">{VIEW_LABELS[activeView]}</span>
              {activeView === 'clients' && selectedClientId && (
                <>
                  <span aria-hidden="true">/</span>
                  <span className="mono">…{selectedClientId.slice(-6)}</span>
                </>
              )}
            </div>
          </div>

          <div className="topbar-right">
            <span className="mode-indicator">
              Mode: <strong>{mode === 'demo' ? 'Demo sandbox' : 'Live API'}</strong>
            </span>
            <button type="button" className="btn btn-secondary btn-sm" onClick={handleLogout}>
              Sign out
            </button>
          </div>
        </header>

        <main className="page-content">
          {activeView === 'overview' && (
            <OverviewView onNavigate={navigateTo} onSelectClient={handleSelectClient} />
          )}
          {activeView === 'events' && (
            <EventsView initialDomainFilter={domainFilter} onNotify={notify} />
          )}
          {activeView === 'clients' && (
            <ClientsView selectedClientId={selectedClientId} onSelectClient={setSelectedClientId} />
          )}
          {activeView === 'alerts' && (
            <AlertsView userRole={user.role} onSelectClient={handleSelectClient} onNotify={notify} />
          )}
          {activeView === 'incidents' && (
            <IncidentsView userRole={user.role} onNotify={notify} />
          )}
          {activeView === 'domains' && (
            <DomainsView onInspectDomainEvents={handleInspectDomainEvents} />
          )}
          {activeView === 'threat-intel' && <ThreatIntelView />}
          {activeView === 'managed-lists' && (
            <ManagedListsView userRole={user.role} onNotify={notify} />
          )}
          {activeView === 'dynamic-lists' && (
            <DynamicListsView userRole={user.role} onNotify={notify} />
          )}
          {activeView === 'rules' && (
            <RulesView userRole={user.role} onNotify={notify} />
          )}
          {activeView === 'scoring' && (
            <ScoringView userRole={user.role} onNotify={notify} />
          )}
          {activeView === 'actions' && (
            <ActionsView userRole={user.role} onNotify={notify} />
          )}
          {activeView === 'whitelist' && (
            <WhitelistView userRole={user.role} onNotify={notify} />
          )}
          {activeView === 'settings' && (
            <SettingsView userRole={user.role} onNotify={notify} />
          )}
          {activeView === 'users' && (
            <UsersView userRole={user.role} onNotify={notify} />
          )}
          {activeView === 'api-explorer' && <ApiExplorerView />}
        </main>
      </div>

      <ToastStack
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
