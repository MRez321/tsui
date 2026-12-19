import React, { useEffect, useState, useCallback } from 'react';
import { Plus, RefreshCw, Download, Play } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatUtc, triggerFileDownload } from '../utils/formatters';
import { validateReason } from '../utils/validators';
import { EmptyState, ErrorBanner, LoadingRows, Modal, ScoreBar, StateText } from './UiPrimitives';

const PREDICATE_TYPES = [
  'score_threshold',
  'alert_state',
  'list_match',
  'pattern_signal',
  'whitelist_presence',
  'exact_domain',
  'domain_subtree',
  'domain_regex',
  'query_type',
  'query_status',
  'rule_match',
];

export function DynamicListsView({
  userRole,
  onNotify,
}: {
  userRole: 'admin' | 'operator';
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [lists, setLists] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [membership, setMembership] = useState<any[]>([]);
  const [history, setHistory] = useState<any[]>([]);
  const [previewResult, setPreviewResult] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newCron, setNewCron] = useState('*/15 * * * *');
  const [newReason, setNewReason] = useState('');

  const [condOpen, setCondOpen] = useState(false);
  const [composition, setComposition] = useState('all');
  const [predicate, setPredicate] = useState('score_threshold');
  const [predValue, setPredValue] = useState('300');
  const [condReason, setCondReason] = useState('');

  const loadLists = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.dynamicLists.list({ limit: 100 });
      const rows = res.items || [];
      setLists(rows);
      if (rows.length && !selectedId) setSelectedId(rows[0].id);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  const loadDetail = useCallback(async (id: string) => {
    try {
      const [d, m, h] = await Promise.all([
        api.dynamicLists.get(id),
        api.dynamicLists.membership(id, { limit: 100 }),
        api.dynamicLists.membershipHistory(id, { limit: 50 }),
      ]);
      setDetail(d);
      setMembership(m.items || []);
      setHistory(h.items || []);
    } catch (err) {
      setError(err);
    }
  }, []);

  useEffect(() => {
    loadLists();
  }, [loadLists]);

  useEffect(() => {
    if (selectedId) {
      setPreviewResult(null);
      loadDetail(selectedId);
    }
  }, [selectedId, loadDetail]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    const errMsg = validateReason(newReason);
    if (errMsg) return onNotify('error', 'Validation error', errMsg);
    setBusy(true);
    try {
      const created = await api.dynamicLists.create({
        name: newName.trim(),
        kind: 'client_list',
        schedule_cron: newCron.trim(),
        reason: newReason.trim(),
      });
      onNotify('ok', 'Dynamic list created', created.name);
      setCreateOpen(false);
      setNewName('');
      setNewReason('');
      await loadLists();
      setSelectedId(created.id);
    } catch (err: any) {
      onNotify('error', 'Create failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleStageCondition(e: React.FormEvent) {
    e.preventDefault();
    if (!detail) return;
    const errMsg = validateReason(condReason);
    if (errMsg) return onNotify('error', 'Validation error', errMsg);
    setBusy(true);
    try {
      const predObj =
        predicate === 'score_threshold'
          ? { predicate, threshold: Number(predValue) || 250 }
          : { predicate, value: predValue };
      await api.dynamicLists.stageConditions(detail.id, {
        composition,
        predicates: [predObj],
        reason: condReason.trim(),
      });
      onNotify('ok', 'Condition staged', 'New condition revision added.');
      setCondOpen(false);
      setCondReason('');
      loadDetail(detail.id);
    } catch (err: any) {
      onNotify('error', 'Stage failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handlePreviewOrEval(mode: 'preview' | 'evaluate') {
    if (!detail?.conditions?.length) {
      onNotify('error', 'No conditions', 'Stage a condition revision before evaluating.');
      return;
    }
    const activeCond = detail.conditions.find((c: any) => c.state === 'active') || detail.conditions[0];
    setBusy(true);
    try {
      const payload = {
        condition_revision_id: activeCond.id,
        window_minutes: 60,
        reason: `Console ${mode} run`,
      };
      const res =
        mode === 'preview'
          ? await api.dynamicLists.preview(detail.id, payload)
          : await api.dynamicLists.evaluate(detail.id, payload);
      setPreviewResult(res);
      onNotify('ok', mode === 'preview' ? 'Preview ready' : 'Membership updated', `Matched ${res.matched_clients ?? 0} clients.`);
      if (mode === 'evaluate') loadDetail(detail.id);
    } catch (err: any) {
      onNotify('error', `${mode} failed`, err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleExport(format: 'csv' | 'txt') {
    if (!detail) return;
    try {
      const content = await api.dynamicLists.export(detail.id, { format });
      triggerFileDownload(content, `${detail.name}.${format}`, format === 'csv' ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8');
      onNotify('ok', 'Export downloaded', `Saved ${detail.name}.${format}`);
    } catch (err: any) {
      onNotify('error', 'Export failed', err?.message);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Dynamic client lists</h1>
          <p className="page-subtitle">Define safe predicate-based lists, run bounded previews, and export membership.</p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={loadLists} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
          {userRole === 'admin' && (
            <button type="button" className="btn btn-primary" onClick={() => setCreateOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              New dynamic list
            </button>
          )}
        </div>
      </div>

      <ErrorBanner error={error} onRetry={loadLists} />

      {loading ? (
        <div className="panel"><LoadingRows rows={4} /></div>
      ) : lists.length === 0 ? (
        <div className="panel">
          <EmptyState title="No dynamic lists" description="Create a dynamic list to group clients by telemetry conditions." />
        </div>
      ) : (
        <div className="split-workspace">
          <aside className="list-rail">
            {lists.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`list-rail-item${selectedId === item.id ? ' active' : ''}`}
                onClick={() => setSelectedId(item.id)}
              >
                <div className="list-rail-title truncate">{item.name}</div>
                <div className="meta-line">
                  <StateText value={item.state} />
                  <span className="meta-sep">·</span>
                  <span className="mono">{item.schedule_cron}</span>
                </div>
              </button>
            ))}
          </aside>

          {detail && (
            <div className="stack-md">
              <section className="panel stack-md">
                <div className="page-header">
                  <div>
                    <h2 className="panel-title" style={{ fontSize: 18 }}>{detail.name}</h2>
                    <div className="meta-line" style={{ marginTop: 4 }}>
                      <StateText value={detail.state} />
                      <span className="meta-sep">·</span>
                      <span className="mono">{detail.schedule_cron}</span>
                      <span className="meta-sep">·</span>
                      <span>{membership.length} current members</span>
                    </div>
                  </div>
                  <div className="page-actions">
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => handleExport('csv')}>
                      <Download size={13} aria-hidden="true" /> CSV
                    </button>
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => handleExport('txt')}>
                      TXT
                    </button>
                    {userRole === 'admin' && (
                      <>
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setCondOpen(true)}>
                          Stage condition
                        </button>
                        <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={() => handlePreviewOrEval('preview')}>
                          Preview
                        </button>
                        <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => handlePreviewOrEval('evaluate')}>
                          <Play size={13} aria-hidden="true" /> Evaluate
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {previewResult && (
                  <div className="banner banner-info">
                    <div>
                      <strong>Evaluation summary:</strong> inspected {previewResult.inspected_clients} clients · eligible {previewResult.eligible_clients} · matched <strong>{previewResult.matched_clients}</strong> ({previewResult.window_minutes}m window).
                    </div>
                  </div>
                )}

                <div className="stack-sm">
                  <h3 className="panel-title" style={{ fontSize: 14 }}>Condition revisions</h3>
                  {(detail.conditions || []).map((c: any) => (
                    <div key={c.id || c.version} className="note-item" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                      <div>
                        <div className="meta-line">
                          <strong className="mono" style={{ color: 'var(--text-primary)' }}>v{c.version}</strong>
                          <span className="meta-sep">·</span>
                          <StateText value={c.state} />
                          <span className="meta-sep">·</span>
                          <span>composition: {c.composition}</span>
                        </div>
                        <div className="cell-code text-secondary" style={{ marginTop: 4 }}>{JSON.stringify(c.predicates)}</div>
                      </div>
                      {userRole === 'admin' && c.state !== 'active' && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={async () => {
                            try {
                              await api.dynamicLists.activateCondition(detail.id, c.version, {
                                expected_hash: c.content_hash,
                                reason: 'Activate condition revision via console',
                              });
                              onNotify('ok', 'Condition activated', `v${c.version} is now active.`);
                              loadDetail(detail.id);
                            } catch (err: any) {
                              onNotify('error', 'Activation failed', err?.message);
                            }
                          }}
                        >
                          Activate
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </section>

              <section className="panel-flush">
                <div className="panel-header">
                  <h3 className="panel-title">Current membership ({membership.length})</h3>
                </div>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Client IP</th>
                        <th>Hostname</th>
                        <th>Matched at</th>
                        <th className="num">Score</th>
                      </tr>
                    </thead>
                    <tbody>
                      {membership.map((m) => (
                        <tr key={m.client_id}>
                          <td className="cell-code cell-primary">{m.ip}</td>
                          <td>{m.hostname || '—'}</td>
                          <td className="cell-code text-secondary">{formatUtc(m.matched_at)}</td>
                          <td className="num"><ScoreBar score={m.score} /></td>
                        </tr>
                      ))}
                      {!membership.length && (
                        <tr><td colSpan={4} style={{ padding: 24, textAlign: 'center' }} className="text-muted">No clients matched yet. Run Evaluate to compute membership.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className="panel-flush">
                <div className="panel-header">
                  <h3 className="panel-title">Evaluation history</h3>
                </div>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Evaluated at</th>
                        <th>Event</th>
                        <th className="num">Added</th>
                        <th className="num">Removed</th>
                        <th className="num">Total</th>
                        <th>Reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {history.map((h, i) => (
                        <tr key={i}>
                          <td className="cell-code text-secondary">{formatUtc(h.evaluated_at)}</td>
                          <td>{h.event}</td>
                          <td className="num">+{h.added}</td>
                          <td className="num">-{h.removed}</td>
                          <td className="num">{h.total}</td>
                          <td>{h.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          )}
        </div>
      )}

      {createOpen && (
        <Modal
          title="Create dynamic list"
          onClose={() => setCreateOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>Cancel</button>
              <button type="submit" form="dl-create" className="btn btn-primary" disabled={busy}>Create</button>
            </>
          }
        >
          <form id="dl-create" className="stack-md" onSubmit={handleCreate}>
            <div className="field">
              <label className="field-label" htmlFor="dl-name">List name</label>
              <input id="dl-name" className="input mono" required placeholder="elevated-risk-clients" value={newName} onChange={(e) => setNewName(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="dl-cron">Schedule cron</label>
              <input id="dl-cron" className="input mono" required value={newCron} onChange={(e) => setNewCron(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="dl-reason">Reason</label>
              <textarea id="dl-reason" className="textarea" required value={newReason} onChange={(e) => setNewReason(e.target.value)} />
            </div>
          </form>
        </Modal>
      )}

      {condOpen && (
        <Modal
          title="Stage condition revision"
          onClose={() => setCondOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setCondOpen(false)}>Cancel</button>
              <button type="submit" form="dl-cond" className="btn btn-primary" disabled={busy}>Stage condition</button>
            </>
          }
        >
          <form id="dl-cond" className="stack-md" onSubmit={handleStageCondition}>
            <div className="form-grid">
              <div className="field">
                <label className="field-label" htmlFor="dl-comp">Composition</label>
                <select id="dl-comp" className="select" value={composition} onChange={(e) => setComposition(e.target.value)}>
                  <option value="all">all</option>
                  <option value="any">any</option>
                </select>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="dl-pred">Predicate</label>
                <select id="dl-pred" className="select" value={predicate} onChange={(e) => setPredicate(e.target.value)}>
                  {PREDICATE_TYPES.map((p) => <option key={p} value={p}>{p}</option>)}
                </select>
              </div>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="dl-pval">Threshold or value</label>
              <input id="dl-pval" className="input mono" required value={predValue} onChange={(e) => setPredValue(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="dl-creason">Reason</label>
              <input id="dl-creason" className="input" required value={condReason} onChange={(e) => setCondReason(e.target.value)} placeholder="Adjust risk threshold" />
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
