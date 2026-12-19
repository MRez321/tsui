import React, { useEffect, useState, useCallback } from 'react';
import { Plus, RefreshCw } from 'lucide-react';
import { api, createIdempotencyKey } from '../api/threatSentinelApi';
import { formatDurationSeconds, formatUtc } from '../utils/formatters';
import { validateReason, validateTtlSeconds } from '../utils/validators';
import { EmptyState, ErrorBanner, InfoBanner, LoadingRows, Modal, StateText } from './UiPrimitives';

export function ActionsView({
  userRole,
  onNotify,
}: {
  userRole: 'admin' | 'operator';
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [stateFilter, setStateFilter] = useState('');
  const [items, setItems] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const [proposeOpen, setProposeOpen] = useState(false);
  const [sourceId, setSourceId] = useState('550e8400-e29b-41d4-a716-446655440001');
  const [target, setTarget] = useState('');
  const [ttl, setTtl] = useState('3600');
  const [evidence, setEvidence] = useState('alert-550e8400');
  const [reason, setReason] = useState('');
  const [idempKey, setIdempKey] = useState(() => createIdempotencyKey());

  const [decision, setDecision] = useState<{ action: any; op: 'approve' | 'reject' | 'rollback' } | null>(null);
  const [decReason, setDecReason] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.actions.list({ state: stateFilter || undefined, limit: 100 });
      setItems(res.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [stateFilter]);

  useEffect(() => {
    load();
  }, [load]);

  async function handlePropose(e: React.FormEvent) {
    e.preventDefault();
    const ttlErr = validateTtlSeconds(Number(ttl));
    if (ttlErr) return onNotify('error', 'Invalid TTL', ttlErr);
    const rErr = validateReason(reason);
    if (rErr) return onNotify('error', 'Validation error', rErr);
    const refs = evidence.split(',').map((s) => s.trim()).filter(Boolean);
    if (!refs.length) return onNotify('error', 'Evidence required', 'Provide at least one evidence reference.');
    setBusy(true);
    try {
      await api.actions.propose(
        {
          source_id: sourceId.trim(),
          kind: 'domain',
          target: target.trim(),
          evidence_refs: refs,
          ttl_seconds: Number(ttl),
          reason: reason.trim(),
        },
        idempKey
      );
      onNotify('ok', 'Action proposed', `Queued exact-domain action for ${target.trim()}.`);
      setProposeOpen(false);
      setTarget('');
      setReason('');
      setIdempKey(createIdempotencyKey());
      load();
    } catch (err: any) {
      onNotify('error', 'Proposal failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDecision(e: React.FormEvent) {
    e.preventDefault();
    if (!decision) return;
    const rErr = validateReason(decReason);
    if (rErr) return onNotify('error', 'Validation error', rErr);
    setBusy(true);
    try {
      const payload = { revision: decision.action.revision, reason: decReason.trim() };
      if (decision.op === 'approve') await api.actions.approve(decision.action.id, payload);
      else if (decision.op === 'reject') await api.actions.reject(decision.action.id, payload);
      else await api.actions.rollback(decision.action.id, payload);
      onNotify('ok', `Action ${decision.op}d`, `${decision.action.target} updated.`);
      setDecision(null);
      setDecReason('');
      load();
    } catch (err: any) {
      onNotify('error', `Could not ${decision.op}`, err?.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Response actions</h1>
          <p className="page-subtitle">
            DNS-only exact-domain proposals queued for execution by the engine under separate authorization.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={load} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
          {userRole === 'admin' && (
            <button type="button" className="btn btn-primary" onClick={() => setProposeOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              Propose action
            </button>
          )}
        </div>
      </div>

      <InfoBanner tone="warn">
        The API queues proposals only and never writes directly to ThreatDNS. Execution occurs asynchronously inside the engine.
      </InfoBanner>

      <div className="filter-bar">
        <div className="field">
          <span className="field-label">State</span>
          <div className="segmented" role="tablist">
            {[
              { id: '', label: 'All' },
              { id: 'queued', label: 'Queued' },
              { id: 'approved', label: 'Approved' },
              { id: 'rejected', label: 'Rejected' },
              { id: 'rollback_pending', label: 'Rollback pending' },
            ].map((s) => (
              <button
                key={s.id || 'all'}
                type="button"
                role="tab"
                aria-selected={stateFilter === s.id}
                className={`segmented-btn${stateFilter === s.id ? ' active' : ''}`}
                onClick={() => setStateFilter(s.id)}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={load} />

      <section className="panel-flush">
        {loading ? (
          <LoadingRows rows={5} />
        ) : items.length === 0 ? (
          <EmptyState title="No response actions" description="No proposals match the selected state filter." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Target domain</th>
                  <th>State</th>
                  <th className="num">TTL</th>
                  <th className="num">Rev</th>
                  <th>Reason</th>
                  <th>Updated</th>
                  {userRole === 'admin' && <th>Decision</th>}
                </tr>
              </thead>
              <tbody>
                {items.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <div className="cell-code cell-primary">{a.target}</div>
                      <div className="cell-sub mono">{a.evidence_refs?.join(', ') || '—'}</div>
                    </td>
                    <td><StateText value={a.state} /></td>
                    <td className="num">{formatDurationSeconds(a.ttl_seconds)}</td>
                    <td className="num">{a.revision}</td>
                    <td>{a.reason}</td>
                    <td className="cell-code text-secondary">{formatUtc(a.updated_at || a.created_at)}</td>
                    {userRole === 'admin' && (
                      <td>
                        <div className="row-actions">
                          {a.state === 'queued' && (
                            <>
                              <button type="button" className="btn btn-primary btn-sm" onClick={() => { setDecision({ action: a, op: 'approve' }); setDecReason(''); }}>
                                Approve
                              </button>
                              <button type="button" className="btn btn-danger btn-sm" onClick={() => { setDecision({ action: a, op: 'reject' }); setDecReason(''); }}>
                                Reject
                              </button>
                            </>
                          )}
                          {(a.state === 'approved' || a.state === 'executed') && (
                            <button type="button" className="btn btn-secondary btn-sm" onClick={() => { setDecision({ action: a, op: 'rollback' }); setDecReason(''); }}>
                              Rollback
                            </button>
                          )}
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {proposeOpen && (
        <Modal
          title="Propose exact-domain action"
          subtitle={`Idempotency-Key: ${idempKey}`}
          onClose={() => setProposeOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setProposeOpen(false)}>Cancel</button>
              <button type="submit" form="act-prop" className="btn btn-primary" disabled={busy}>Queue proposal</button>
            </>
          }
        >
          <form id="act-prop" className="stack-md" onSubmit={handlePropose}>
            <div className="field">
              <label className="field-label" htmlFor="act-target">Target domain</label>
              <input id="act-target" className="input mono" required placeholder="malicious.test" value={target} onChange={(e) => setTarget(e.target.value)} />
            </div>
            <div className="form-grid">
              <div className="field">
                <label className="field-label" htmlFor="act-src">Source ID (UUID)</label>
                <input id="act-src" className="input mono" required value={sourceId} onChange={(e) => setSourceId(e.target.value)} />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="act-ttl">TTL seconds (60–86400)</label>
                <input id="act-ttl" className="input tabular" type="number" min="60" max="86400" required value={ttl} onChange={(e) => setTtl(e.target.value)} />
              </div>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="act-ev">Evidence refs (comma-separated)</label>
              <input id="act-ev" className="input mono" required value={evidence} onChange={(e) => setEvidence(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="act-reason">Reason</label>
              <textarea id="act-reason" className="textarea" required value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Confirmed IOC from feed or alert…" />
            </div>
          </form>
        </Modal>
      )}

      {decision && (
        <Modal
          title={`${decision.op[0].toUpperCase()}${decision.op.slice(1)} action`}
          subtitle={`${decision.action.target} · revision ${decision.action.revision}`}
          onClose={() => setDecision(null)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setDecision(null)}>Cancel</button>
              <button type="submit" form="act-dec" className={`btn ${decision.op === 'reject' ? 'btn-danger' : 'btn-primary'}`} disabled={busy}>
                Confirm {decision.op}
              </button>
            </>
          }
        >
          <form id="act-dec" className="stack-md" onSubmit={handleDecision}>
            <div className="field">
              <label className="field-label" htmlFor="dec-reason">Decision reason</label>
              <textarea id="dec-reason" className="textarea" required value={decReason} onChange={(e) => setDecReason(e.target.value)} placeholder="Document authorization rationale…" />
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}

export function WhitelistView({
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
  const [value, setValue] = useState('');
  const [kind, setKind] = useState('domain');
  const [scope, setScope] = useState('exact');
  const [purpose, setPurpose] = useState('known-benign');
  const [expiresAt, setExpiresAt] = useState('');
  const [reason, setReason] = useState('');

  const [revokeTarget, setRevokeTarget] = useState<any>(null);
  const [revokeReason, setRevokeReason] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.whitelist.list({ limit: 100 });
      setItems(res.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    const rErr = validateReason(reason);
    if (rErr) return onNotify('error', 'Validation error', rErr);
    setBusy(true);
    try {
      await api.whitelist.create({
        kind,
        scope,
        value: value.trim(),
        purpose: purpose.trim(),
        reason: reason.trim(),
        expires_at: expiresAt ? new Date(`${expiresAt}:00Z`).toISOString() : null,
      });
      onNotify('ok', 'Whitelist entry added', value.trim());
      setCreateOpen(false);
      setValue('');
      setReason('');
      load();
    } catch (err: any) {
      onNotify('error', 'Create failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(e: React.FormEvent) {
    e.preventDefault();
    if (!revokeTarget) return;
    const rErr = validateReason(revokeReason);
    if (rErr) return onNotify('error', 'Validation error', rErr);
    setBusy(true);
    try {
      await api.whitelist.revoke(revokeTarget.id, {
        revision: revokeTarget.revision,
        reason: revokeReason.trim(),
      });
      onNotify('ok', 'Entry revoked', revokeTarget.value);
      setRevokeTarget(null);
      setRevokeReason('');
      load();
    } catch (err: any) {
      onNotify('error', 'Revoke failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Response whitelist</h1>
          <p className="page-subtitle">Protect known-benign domains and assets from automated response proposals.</p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={load} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
          {userRole === 'admin' && (
            <button type="button" className="btn btn-primary" onClick={() => setCreateOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              Add entry
            </button>
          )}
        </div>
      </div>

      <ErrorBanner error={error} onRetry={load} />

      <section className="panel-flush">
        {loading ? (
          <LoadingRows rows={4} />
        ) : items.length === 0 ? (
          <EmptyState title="Whitelist is empty" description="Add benign domains that must never be queued for response." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Value</th>
                  <th>Kind / scope</th>
                  <th>Purpose</th>
                  <th>Status</th>
                  <th>Expires</th>
                  <th>Reason</th>
                  {userRole === 'admin' && <th>Action</th>}
                </tr>
              </thead>
              <tbody>
                {items.map((w) => (
                  <tr key={w.id}>
                    <td className="cell-code cell-primary">{w.value}</td>
                    <td className="mono">{w.kind} / {w.scope}</td>
                    <td>{w.purpose}</td>
                    <td><StateText value={w.status || 'active'} /></td>
                    <td className="cell-code text-secondary">{formatUtc(w.expires_at)}</td>
                    <td>{w.reason}</td>
                    {userRole === 'admin' && (
                      <td>
                        {w.status !== 'revoked' && (
                          <button type="button" className="btn btn-danger btn-sm" onClick={() => { setRevokeTarget(w); setRevokeReason(''); }}>
                            Revoke
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {createOpen && (
        <Modal
          title="Add whitelist entry"
          onClose={() => setCreateOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>Cancel</button>
              <button type="submit" form="wl-create" className="btn btn-primary" disabled={busy}>Add entry</button>
            </>
          }
        >
          <form id="wl-create" className="stack-md" onSubmit={handleCreate}>
            <div className="form-grid">
              <div className="field">
                <label className="field-label" htmlFor="wl-kind">Kind</label>
                <select id="wl-kind" className="select" value={kind} onChange={(e) => setKind(e.target.value)}>
                  <option value="domain">domain</option>
                  <option value="ip">ip</option>
                </select>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="wl-scope">Scope</label>
                <select id="wl-scope" className="select" value={scope} onChange={(e) => setScope(e.target.value)}>
                  <option value="exact">exact</option>
                  <option value="subtree">subtree</option>
                </select>
              </div>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="wl-val">Value</label>
              <input id="wl-val" className="input mono" required placeholder="internal.corp.local" value={value} onChange={(e) => setValue(e.target.value)} />
            </div>
            <div className="form-grid">
              <div className="field">
                <label className="field-label" htmlFor="wl-purp">Purpose</label>
                <input id="wl-purp" className="input" required value={purpose} onChange={(e) => setPurpose(e.target.value)} />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="wl-exp">Expires at (UTC, optional)</label>
                <input id="wl-exp" className="input" type="datetime-local" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} />
              </div>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="wl-reason">Reason</label>
              <textarea id="wl-reason" className="textarea" required value={reason} onChange={(e) => setReason(e.target.value)} />
            </div>
          </form>
        </Modal>
      )}

      {revokeTarget && (
        <Modal
          title="Revoke whitelist entry"
          subtitle={`${revokeTarget.value} · revision ${revokeTarget.revision}`}
          onClose={() => setRevokeTarget(null)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setRevokeTarget(null)}>Cancel</button>
              <button type="submit" form="wl-revoke" className="btn btn-danger" disabled={busy}>Revoke entry</button>
            </>
          }
        >
          <form id="wl-revoke" className="stack-md" onSubmit={handleRevoke}>
            <div className="field">
              <label className="field-label" htmlFor="wl-rev-r">Reason</label>
              <textarea id="wl-rev-r" className="textarea" required value={revokeReason} onChange={(e) => setRevokeReason(e.target.value)} />
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
