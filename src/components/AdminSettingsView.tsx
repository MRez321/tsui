import React, { useEffect, useState, useCallback } from 'react';
import { Plus, RefreshCw, Save } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatUtc } from '../utils/formatters';
import { validatePassword, validateReason } from '../utils/validators';
import { EmptyState, ErrorBanner, InfoBanner, LoadingRows, Modal, StateText } from './UiPrimitives';

export function SettingsView({
  userRole,
  onNotify,
}: {
  userRole: 'admin' | 'operator';
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [data, setData] = useState<any>(null);
  const [days, setDays] = useState('7');
  const [minComplete, setMinComplete] = useState('3');
  const [minEvents, setMinEvents] = useState('100');
  const [reason, setReason] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.settings.get();
      setData(res);
      setDays(String(res.settings?.['baseline.days'] ?? 7));
      setMinComplete(String(res.settings?.['baseline.minimum_complete_days'] ?? 3));
      setMinEvents(String(res.settings?.['baseline.minimum_events'] ?? 100));
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!data) return;
    const rErr = validateReason(reason, 1);
    if (rErr) return onNotify('error', 'Reason required', rErr);
    setBusy(true);
    try {
      const updated = await api.settings.patch({
        revision: data.revision,
        changes: {
          'baseline.days': Number(days),
          'baseline.minimum_complete_days': Number(minComplete),
          'baseline.minimum_events': Number(minEvents),
        },
        reason: reason.trim(),
      });
      setData(updated);
      setReason('');
      onNotify('ok', 'Settings saved', `Baseline configuration updated to revision ${updated.revision}.`);
    } catch (err: any) {
      onNotify('error', 'Save failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Baseline settings</h1>
          <p className="page-subtitle">Redacted runtime settings. Secrets, source, auth, and response controls are excluded by policy.</p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={load} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" />
          Refresh
        </button>
      </div>

      <ErrorBanner error={error} onRetry={load} />

      <div className="grid-asymmetric">
        <form className="panel stack-md" onSubmit={handleSave}>
          <div className="panel-header" style={{ paddingBottom: 12, marginBottom: 4 }}>
            <div>
              <h2 className="panel-title">Editable baseline parameters</h2>
              <p className="panel-description">Revision {data?.revision ?? '—'} · Updated {formatUtc(data?.updated_at)}</p>
            </div>
          </div>

          {loading ? (
            <LoadingRows rows={3} />
          ) : (
            <>
              <div className="field">
                <label className="field-label" htmlFor="set-days">baseline.days</label>
                <input id="set-days" className="input tabular" type="number" min="1" max="90" disabled={userRole !== 'admin'} value={days} onChange={(e) => setDays(e.target.value)} required />
                <span className="field-hint">Rolling window length used to compute client baselines.</span>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="set-min-days">baseline.minimum_complete_days</label>
                <input id="set-min-days" className="input tabular" type="number" min="1" max="90" disabled={userRole !== 'admin'} value={minComplete} onChange={(e) => setMinComplete(e.target.value)} required />
                <span className="field-hint">Required full collection days before marking a client baseline ready.</span>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="set-min-ev">baseline.minimum_events</label>
                <input id="set-min-ev" className="input tabular" type="number" min="1" disabled={userRole !== 'admin'} value={minEvents} onChange={(e) => setMinEvents(e.target.value)} required />
                <span className="field-hint">Minimum observed queries required before deviation scoring activates.</span>
              </div>
              {userRole === 'admin' && (
                <>
                  <div className="field">
                    <label className="field-label" htmlFor="set-reason">Change reason</label>
                    <input id="set-reason" className="input" placeholder="Extend baseline window for seasonal patterns" value={reason} onChange={(e) => setReason(e.target.value)} required />
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                    <button type="submit" className="btn btn-primary" disabled={busy}>
                      <Save size={14} aria-hidden="true" />
                      {busy ? 'Saving…' : 'Save settings'}
                    </button>
                  </div>
                </>
              )}
            </>
          )}
        </form>

        <section className="panel stack-md">
          <h2 className="panel-title">Connection configuration</h2>
          <div className="kv-grid">
            <div className="kv-item">
              <span className="kv-key">Client mode</span>
              <span className="kv-val" style={{ textTransform: 'capitalize' }}>{api.getMode()}</span>
            </div>
            <div className="kv-item">
              <span className="kv-key">API base URL</span>
              <span className="kv-val mono">{api.getBaseUrl() || '(same-origin)'}</span>
            </div>
          </div>
          <InfoBanner>
            All API calls flow through the centralized client in <span className="mono">src/api/threatSentinelApi.js</span> with automatic <span className="mono">X-CSRF-Token</span> injection.
          </InfoBanner>
        </section>
      </div>
    </div>
  );
}

export function UsersView({
  userRole,
  onNotify,
}: {
  userRole: 'admin' | 'operator';
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [items, setItems] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const [createOpen, setCreateOpen] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<'operator' | 'admin'>('operator');

  const load = useCallback(async () => {
    if (userRole !== 'admin') {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.users.list({ limit: 100 });
      setItems(res.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [userRole]);

  useEffect(() => {
    load();
  }, [load]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    const pErr = validatePassword(password, 12);
    if (pErr) return onNotify('error', 'Password policy', pErr);
    setBusy(true);
    try {
      await api.users.create({ username: username.trim(), password, role });
      onNotify('ok', 'User created', `Account "${username.trim()}" created as ${role}.`);
      setCreateOpen(false);
      setUsername('');
      setPassword('');
      load();
    } catch (err: any) {
      onNotify('error', 'Create failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function toggleActive(user: any) {
    setBusy(true);
    try {
      await api.users.update(user.id, {
        active: !user.active,
        reason: `${user.active ? 'Deactivate' : 'Reactivate'} user via console`,
      });
      onNotify('ok', 'User updated', `${user.username} is now ${!user.active ? 'active' : 'inactive'}.`);
      load();
    } catch (err: any) {
      onNotify('error', 'Update failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  if (userRole !== 'admin') {
    return (
      <div className="panel">
        <EmptyState
          title="Admin access required"
          description="User inventory and account mutations (/api/v1/users) are restricted to admin principals."
        />
      </div>
    );
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Users</h1>
          <p className="page-subtitle">Manage admin and operator accounts with minimum 12-character password enforcement.</p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={load} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setCreateOpen(true)}>
            <Plus size={14} aria-hidden="true" />
            Create user
          </button>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={load} />

      <section className="panel-flush">
        {loading ? (
          <LoadingRows rows={4} />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Last login</th>
                  <th>Created</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {items.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <div className="cell-primary mono">{u.username}</div>
                      <div className="cell-sub mono">{u.id}</div>
                    </td>
                    <td style={{ textTransform: 'capitalize' }}>{u.role}</td>
                    <td><StateText value={u.active ? 'active' : 'retired'} label={u.active ? 'Active' : 'Inactive'} /></td>
                    <td className="cell-code text-secondary">{formatUtc(u.last_login_at)}</td>
                    <td className="cell-code text-secondary">{formatUtc(u.created_at)}</td>
                    <td>
                      <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={() => toggleActive(u)}>
                        {u.active ? 'Deactivate' : 'Activate'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {createOpen && (
        <Modal
          title="Create user account"
          onClose={() => setCreateOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>Cancel</button>
              <button type="submit" form="usr-create" className="btn btn-primary" disabled={busy}>Create user</button>
            </>
          }
        >
          <form id="usr-create" className="stack-md" onSubmit={handleCreate}>
            <div className="field">
              <label className="field-label" htmlFor="uc-name">Username</label>
              <input id="uc-name" className="input mono" minLength={3} maxLength={64} required value={username} onChange={(e) => setUsername(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="uc-pass">Password (min 12 chars)</label>
              <input id="uc-pass" className="input" type="password" minLength={12} required value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="uc-role">Role</label>
              <select id="uc-role" className="select" value={role} onChange={(e) => setRole(e.target.value as any)}>
                <option value="operator">operator (read-only + feedback)</option>
                <option value="admin">admin (full mutations)</option>
              </select>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
