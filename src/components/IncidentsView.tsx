import React, { useEffect, useState, useCallback } from 'react';
import { Plus, RefreshCw } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatUtc } from '../utils/formatters';
import { validateReason } from '../utils/validators';
import { Drawer, EmptyState, ErrorBanner, LoadingRows, Modal, StateText } from './UiPrimitives';

export function IncidentsView({
  userRole,
  onNotify,
}: {
  userRole: 'admin' | 'operator';
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [statusFilter, setStatusFilter] = useState('');
  const [items, setItems] = useState<any[]>([]);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [noteBody, setNoteBody] = useState('');
  const [nextStatus, setNextStatus] = useState('investigating');
  const [statusReason, setStatusReason] = useState('');

  const [createOpen, setCreateOpen] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newSeverity, setNewSeverity] = useState('high');
  const [selectedAlertIds, setSelectedAlertIds] = useState<string[]>([]);
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadList = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [incRes, alRes] = await Promise.all([
        api.incidents.list({ status: statusFilter || undefined, limit: 100 }),
        api.alerts.list({ limit: 50 }),
      ]);
      setItems(incRes.items || []);
      setAlerts(alRes.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  const loadDetail = useCallback(async (id: string) => {
    try {
      const res = await api.incidents.get(id);
      setDetail(res);
      setNextStatus(res.status || 'investigating');
    } catch (err: any) {
      onNotify('error', 'Failed to load incident', err?.message);
    }
  }, [onNotify]);

  useEffect(() => {
    loadList();
  }, [loadList]);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId);
    else setDetail(null);
  }, [selectedId, loadDetail]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!newTitle.trim()) {
      setFormError('Incident title is required.');
      return;
    }
    setBusy(true);
    setFormError(null);
    try {
      const created = await api.incidents.create({
        title: newTitle.trim(),
        severity: newSeverity,
        alert_ids: selectedAlertIds,
      });
      onNotify('ok', 'Incident created', created.title);
      setCreateOpen(false);
      setNewTitle('');
      setSelectedAlertIds([]);
      await loadList();
      setSelectedId(created.id);
    } catch (err: any) {
      setFormError(err?.message || 'Failed to create incident.');
    } finally {
      setBusy(false);
    }
  }

  async function handleAddNote(e: React.FormEvent) {
    e.preventDefault();
    if (!detail || !noteBody.trim()) return;
    setBusy(true);
    try {
      await api.incidents.addNote(detail.id, noteBody.trim());
      setNoteBody('');
      onNotify('ok', 'Note added', 'Analyst note appended to incident.');
      loadDetail(detail.id);
    } catch (err: any) {
      onNotify('error', 'Could not add note', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handlePatchStatus(e: React.FormEvent) {
    e.preventDefault();
    if (!detail) return;
    const msg = validateReason(statusReason, 1);
    if (msg) {
      onNotify('error', 'Validation error', msg);
      return;
    }
    setBusy(true);
    try {
      await api.incidents.patch(detail.id, {
        revision: detail.revision,
        status: nextStatus,
        reason: statusReason.trim(),
      });
      setStatusReason('');
      onNotify('ok', 'Incident updated', `Status changed to ${nextStatus}.`);
      loadDetail(detail.id);
      loadList();
    } catch (err: any) {
      onNotify('error', 'Update failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Incidents</h1>
          <p className="page-subtitle">
            Correlated case records combining observed alerts, inferred correlations, and analyst notes.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={loadList} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
          {userRole === 'admin' && (
            <button type="button" className="btn btn-primary" onClick={() => setCreateOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              New incident
            </button>
          )}
        </div>
      </div>

      <div className="filter-bar">
        <div className="field">
          <span className="field-label">Status</span>
          <div className="segmented" role="tablist">
            {[
              { id: '', label: 'All' },
              { id: 'open', label: 'Open' },
              { id: 'investigating', label: 'Investigating' },
              { id: 'closed', label: 'Closed' },
            ].map((s) => (
              <button
                key={s.id || 'all'}
                type="button"
                role="tab"
                aria-selected={statusFilter === s.id}
                className={`segmented-btn${statusFilter === s.id ? ' active' : ''}`}
                onClick={() => setStatusFilter(s.id)}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={loadList} />

      <section className="panel-flush">
        {loading ? (
          <LoadingRows rows={5} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No incidents"
            description="Create an incident to group related alerts and record analyst findings."
            action={userRole === 'admin' ? <button type="button" className="btn btn-primary" onClick={() => setCreateOpen(true)}>Create incident</button> : undefined}
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Assignee</th>
                  <th className="num">Alerts</th>
                  <th className="num">Rev</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {items.map((inc) => (
                  <tr key={inc.id} className="clickable" onClick={() => setSelectedId(inc.id)}>
                    <td>
                      <div className="cell-primary">{inc.title}</div>
                      <div className="cell-sub mono">{inc.id}</div>
                    </td>
                    <td><StateText value={inc.severity} /></td>
                    <td><StateText value={inc.status} /></td>
                    <td>{inc.assigned_username || 'Unassigned'}</td>
                    <td className="num">{inc.alert_ids?.length ?? 0}</td>
                    <td className="num">{inc.revision}</td>
                    <td className="cell-code text-secondary">{formatUtc(inc.updated_at || inc.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {detail && (
        <Drawer
          title={detail.title}
          subtitle={`${detail.id} · revision ${detail.revision}`}
          onClose={() => setSelectedId(null)}
        >
          <div className="kv-grid">
            <div className="kv-item">
              <span className="kv-key">Severity</span>
              <span className="kv-val"><StateText value={detail.severity} /></span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Status</span>
              <span className="kv-val"><StateText value={detail.status} /></span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Assignee</span>
              <span className="kv-val">{detail.assigned_username || 'Unassigned'}</span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Updated</span>
              <span className="kv-val mono">{formatUtc(detail.updated_at)}</span>
            </div>
          </div>

          {userRole === 'admin' && (
            <form className="panel stack-sm" style={{ padding: 14 }} onSubmit={handlePatchStatus}>
              <div className="panel-title" style={{ fontSize: 13.5 }}>Update incident state</div>
              <div className="form-grid">
                <div className="field">
                  <label className="field-label" htmlFor="inc-upd-status">Status</label>
                  <select id="inc-upd-status" className="select" value={nextStatus} onChange={(e) => setNextStatus(e.target.value)}>
                    <option value="open">open</option>
                    <option value="investigating">investigating</option>
                    <option value="closed">closed</option>
                  </select>
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="inc-upd-reason">Reason</label>
                  <input
                    id="inc-upd-reason"
                    className="input"
                    placeholder="Reason for status change"
                    value={statusReason}
                    onChange={(e) => setStatusReason(e.target.value)}
                    required
                  />
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                <button type="submit" className="btn btn-secondary btn-sm" disabled={busy}>
                  Update status
                </button>
              </div>
            </form>
          )}

          <div className="stack-sm">
            <h3 className="panel-title" style={{ fontSize: 14 }}>Observed alerts ({detail.observed_alerts?.length || 0})</h3>
            {(detail.observed_alerts || []).map((al: any) => (
              <div key={al.id} className="note-item">
                <div className="meta-line">
                  <strong className="mono" style={{ color: 'var(--text-primary)' }}>{al.rule_id}</strong>
                  <span className="meta-sep">·</span>
                  <span>observed</span>
                  <span className="meta-sep">·</span>
                  <StateText value={al.severity} />
                </div>
                <div className="note-body">{al.summary}</div>
              </div>
            ))}
            {!detail.observed_alerts?.length && <p className="field-hint">No linked alerts.</p>}
          </div>

          <div className="stack-sm">
            <h3 className="panel-title" style={{ fontSize: 14 }}>Inferred correlations ({detail.inferred_correlations?.length || 0})</h3>
            {(detail.inferred_correlations || []).map((c: any) => (
              <div key={c.id} className="note-item">
                <div className="meta-line">
                  <strong className="mono" style={{ color: 'var(--text-primary)' }}>{c.rule_id}</strong>
                  <span className="meta-sep">·</span>
                  <span>inferred</span>
                </div>
                <div className="note-body">{c.summary}</div>
              </div>
            ))}
            {!detail.inferred_correlations?.length && <p className="field-hint">No inferred correlations attached.</p>}
          </div>

          <div className="stack-sm">
            <h3 className="panel-title" style={{ fontSize: 14 }}>Analyst notes ({detail.notes?.length || 0})</h3>
            {(detail.notes || []).map((note: any) => (
              <div key={note.id} className="note-item">
                <div className="meta-line">
                  <strong style={{ color: 'var(--text-primary)' }}>{note.author}</strong>
                  <span className="meta-sep">·</span>
                  <span>analyst</span>
                  <span className="meta-sep">·</span>
                  <span className="mono">{formatUtc(note.created_at)}</span>
                </div>
                <div className="note-body">{note.body}</div>
              </div>
            ))}
            {userRole === 'admin' && (
              <form className="stack-sm" style={{ marginTop: 8 }} onSubmit={handleAddNote}>
                <label className="field-label" htmlFor="inc-note">Append note</label>
                <textarea
                  id="inc-note"
                  className="textarea"
                  placeholder="Record investigation findings or containment status…"
                  value={noteBody}
                  onChange={(e) => setNoteBody(e.target.value)}
                  required
                />
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
                    Add note
                  </button>
                </div>
              </form>
            )}
          </div>
        </Drawer>
      )}

      {createOpen && (
        <Modal
          title="Create incident"
          subtitle="Link one or more existing alerts to start a tracked investigation."
          onClose={() => setCreateOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>Cancel</button>
              <button type="submit" form="inc-create-form" className="btn btn-primary" disabled={busy}>
                {busy ? 'Creating…' : 'Create incident'}
              </button>
            </>
          }
        >
          <form id="inc-create-form" className="stack-md" onSubmit={handleCreate}>
            {formError && <ErrorBanner error={formError} />}
            <div className="field">
              <label className="field-label" htmlFor="inc-title">Title</label>
              <input
                id="inc-title"
                className="input"
                maxLength={200}
                placeholder="Suspicious DGA wave on host…"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="inc-sev">Severity</label>
              <select id="inc-sev" className="select" value={newSeverity} onChange={(e) => setNewSeverity(e.target.value)}>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </select>
            </div>
            <div className="field">
              <span className="field-label">Link alerts (optional)</span>
              <div className="stack-sm" style={{ maxHeight: 190, overflowY: 'auto', padding: '8px 10px', border: '1px solid var(--border-subtle)', borderRadius: 6 }}>
                {alerts.map((al) => (
                  <label key={al.id} className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={selectedAlertIds.includes(al.id)}
                      onChange={(e) => {
                        setSelectedAlertIds((prev) =>
                          e.target.checked ? [...prev, al.id] : prev.filter((id) => id !== al.id)
                        );
                      }}
                    />
                    <span className="mono" style={{ fontSize: 12.5 }}>{al.rule_id}</span>
                    <span className="text-muted" style={{ fontSize: 12 }}>({al.severity} · {al.client_ip || 'client'})</span>
                  </label>
                ))}
              </div>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
