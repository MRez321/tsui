import React, { useEffect, useState, useCallback } from 'react';
import { Plus, RefreshCw, Play } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatUtc, fromDatetimeLocal } from '../utils/formatters';
import { safeJsonParse, validateReason, validateTimeWindow } from '../utils/validators';
import { EmptyState, ErrorBanner, LoadingRows, Modal, StateText } from './UiPrimitives';

export function RulesView({
  userRole,
  onNotify,
}: {
  userRole: 'admin' | 'operator';
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [tab, setTab] = useState<'catalog' | 'schemas' | 'simulator'>('catalog');
  const [rules, setRules] = useState<any[]>([]);
  const [schemas, setSchemas] = useState<any[]>([]);
  const [stateFilter, setStateFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const [createOpen, setCreateOpen] = useState(false);
  const [newRule, setNewRule] = useState({
    rule_id: '',
    detector_kind: 'burst',
    family: 'volume',
    window_size: '5m',
    cooldown_seconds: '300',
    severity: 'medium',
    conditionsJson: '{"threshold_count": 120, "window_seconds": 300}',
    reason: '',
  });

  // Simulator state
  const [simRuleKey, setSimRuleKey] = useState('');
  const [simSourceId, setSimSourceId] = useState('550e8400-e29b-41d4-a716-446655440001');
  const [simStart, setSimStart] = useState('2026-12-10T00:00');
  const [simEnd, setSimEnd] = useState('2026-12-19T12:00');
  const [simMaxWindows, setSimMaxWindows] = useState('100');
  const [simReason, setSimReason] = useState('Pre-activation impact check');
  const [simResult, setSimResult] = useState<any>(null);
  const [simError, setSimError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [rRes, sRes] = await Promise.all([
        api.rules.list({ state: stateFilter || undefined, limit: 100 }),
        api.rules.schemas(),
      ]);
      const ruleRows = rRes.items || [];
      setRules(ruleRows);
      setSchemas(sRes.schemas || sRes.items || []);
      if (ruleRows.length && !simRuleKey) {
        setSimRuleKey(`${ruleRows[0].rule_id}::${ruleRows[0].version}`);
      }
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [stateFilter, simRuleKey]);

  useEffect(() => {
    load();
  }, [load]);

  async function handleCreateRule(e: React.FormEvent) {
    e.preventDefault();
    const parsed = safeJsonParse<Record<string, any>>(newRule.conditionsJson);
    if (!parsed.ok) return onNotify('error', 'Invalid conditions JSON', parsed.error);
    const rErr = validateReason(newRule.reason);
    if (rErr) return onNotify('error', 'Validation error', rErr);
    setBusy(true);
    try {
      await api.rules.create({
        rule_id: newRule.rule_id.trim(),
        detector_kind: newRule.detector_kind,
        family: newRule.family.trim(),
        window_size: newRule.window_size.trim(),
        cooldown_seconds: Number(newRule.cooldown_seconds) || 300,
        severity: newRule.severity,
        conditions: parsed.value,
        reason: newRule.reason.trim(),
      });
      onNotify('ok', 'Draft rule created', newRule.rule_id);
      setCreateOpen(false);
      setNewRule((prev) => ({ ...prev, rule_id: '', reason: '' }));
      load();
    } catch (err: any) {
      onNotify('error', 'Create failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleTransition(rule: any, action: 'activate' | 'retire' | 'archive') {
    setBusy(true);
    try {
      const payload = {
        expected_revision: rule.revision,
        reason: `${action} rule ${rule.rule_id} v${rule.version} via console`,
      };
      if (action === 'activate') await api.rules.activateVersion(rule.rule_id, rule.version, payload);
      else if (action === 'retire') await api.rules.retireVersion(rule.rule_id, rule.version, payload);
      else await api.rules.archiveVersion(rule.rule_id, rule.version, payload);
      onNotify('ok', `Rule ${action}d`, `${rule.rule_id} v${rule.version}`);
      load();
    } catch (err: any) {
      onNotify('error', `Could not ${action}`, err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleSimulate(e: React.FormEvent) {
    e.preventDefault();
    setSimError(null);
    const [ruleId, verStr] = simRuleKey.split('::');
    const rule = rules.find((r) => r.rule_id === ruleId && String(r.version) === verStr);
    if (!rule) {
      setSimError('Select a rule version to simulate.');
      return;
    }
    const startIso = fromDatetimeLocal(simStart);
    const endIso = fromDatetimeLocal(simEnd);
    const rangeErr = validateTimeWindow(startIso, endIso, 31);
    if (rangeErr) {
      setSimError(rangeErr);
      return;
    }
    setBusy(true);
    try {
      const res = await api.rules.simulate({
        rule_id: rule.rule_id,
        version: rule.version,
        expected_content_hash: rule.content_hash,
        source_id: simSourceId.trim(),
        start: startIso,
        end: endIso,
        max_windows: Number(simMaxWindows) || 100,
        reason: simReason.trim(),
      });
      setSimResult(res);
      onNotify('ok', 'Simulation complete', `Evaluated ${res.windows_evaluated} windows.`);
    } catch (err: any) {
      setSimError(err?.message || 'Simulation failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Detection rules</h1>
          <p className="page-subtitle">
            Manage versioned safe detector rules, browse supported schemas, and run bounded read-only simulations.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={load} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
          {userRole === 'admin' && (
            <button type="button" className="btn btn-primary" onClick={() => setCreateOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              New rule
            </button>
          )}
        </div>
      </div>

      <div className="tab-bar" role="tablist">
        <button type="button" role="tab" aria-selected={tab === 'catalog'} className={`tab-btn${tab === 'catalog' ? ' active' : ''}`} onClick={() => setTab('catalog')}>
          Rule catalog ({rules.length})
        </button>
        <button type="button" role="tab" aria-selected={tab === 'simulator'} className={`tab-btn${tab === 'simulator' ? ' active' : ''}`} onClick={() => setTab('simulator')}>
          Rule simulator
        </button>
        <button type="button" role="tab" aria-selected={tab === 'schemas'} className={`tab-btn${tab === 'schemas' ? ' active' : ''}`} onClick={() => setTab('schemas')}>
          Detector schemas ({schemas.length})
        </button>
      </div>

      <ErrorBanner error={error} onRetry={load} />

      {tab === 'catalog' && (
        <>
          <div className="filter-bar">
            <div className="field">
              <span className="field-label">State</span>
              <div className="segmented" role="tablist">
                {[
                  { id: '', label: 'All' },
                  { id: 'active', label: 'Active' },
                  { id: 'draft', label: 'Draft' },
                  { id: 'retired', label: 'Retired' },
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

          <section className="panel-flush">
            {loading ? (
              <LoadingRows rows={5} />
            ) : rules.length === 0 ? (
              <EmptyState title="No rules found" description="Create a new rule or adjust the state filter." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Rule ID</th>
                      <th>Detector</th>
                      <th>Family</th>
                      <th>Severity</th>
                      <th>State</th>
                      <th>Window / cooldown</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rules.map((r) => (
                      <tr key={`${r.rule_id}-${r.version}`}>
                        <td>
                          <div className="cell-code cell-primary">{r.rule_id} <span className="text-muted">v{r.version}</span></div>
                          <div className="cell-sub">{r.reason}</div>
                        </td>
                        <td className="mono">{r.detector_kind}</td>
                        <td>{r.family}</td>
                        <td><StateText value={r.severity} /></td>
                        <td>
                          <StateText value={r.state} />
                          <div className="cell-sub mono">rev {r.revision}</div>
                        </td>
                        <td className="cell-code text-secondary">{r.window_size} / {r.cooldown_seconds}s</td>
                        <td>
                          <div className="row-actions">
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => {
                                setSimRuleKey(`${r.rule_id}::${r.version}`);
                                setTab('simulator');
                              }}
                            >
                              Simulate
                            </button>
                            {userRole === 'admin' && r.state === 'draft' && (
                              <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => handleTransition(r, 'activate')}>
                                Activate
                              </button>
                            )}
                            {userRole === 'admin' && r.state === 'active' && (
                              <button type="button" className="btn btn-danger btn-sm" disabled={busy} onClick={() => handleTransition(r, 'retire')}>
                                Retire
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}

      {tab === 'simulator' && (
        <div className="stack-md">
          <form className="panel stack-md" onSubmit={handleSimulate}>
            <div>
              <h2 className="panel-title">Bounded rule simulation</h2>
              <p className="panel-description">Read-only evaluation: single source, max 31 days, max 1000 windows.</p>
            </div>
            {simError && <ErrorBanner error={simError} />}
            <div className="form-grid">
              <div className="field">
                <label className="field-label" htmlFor="sim-rule">Rule version</label>
                <select id="sim-rule" className="select mono" value={simRuleKey} onChange={(e) => setSimRuleKey(e.target.value)}>
                  {rules.map((r) => (
                    <option key={`${r.rule_id}-${r.version}`} value={`${r.rule_id}::${r.version}`}>
                      {r.rule_id} (v{r.version} · {r.state})
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="sim-src">Source ID (UUID)</label>
                <input id="sim-src" className="input mono" required value={simSourceId} onChange={(e) => setSimSourceId(e.target.value)} />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="sim-start">Start (UTC)</label>
                <input id="sim-start" className="input" type="datetime-local" required value={simStart} onChange={(e) => setSimStart(e.target.value)} />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="sim-end">End (UTC)</label>
                <input id="sim-end" className="input" type="datetime-local" required value={simEnd} onChange={(e) => setSimEnd(e.target.value)} />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="sim-max">Max windows</label>
                <input id="sim-max" className="input tabular" type="number" min="1" max="1000" value={simMaxWindows} onChange={(e) => setSimMaxWindows(e.target.value)} />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="sim-reason">Reason</label>
                <input id="sim-reason" className="input" required value={simReason} onChange={(e) => setSimReason(e.target.value)} />
              </div>
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button type="submit" className="btn btn-primary" disabled={busy || userRole !== 'admin'}>
                <Play size={14} aria-hidden="true" />
                {busy ? 'Simulating…' : userRole === 'admin' ? 'Run simulation' : 'Admin required'}
              </button>
            </div>
          </form>

          <section className="panel-flush">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Simulation output</h2>
                <p className="panel-description">Zero writes performed; read-only projection.</p>
              </div>
            </div>
            {!simResult ? (
              <EmptyState title="Ready to simulate" description="Choose a rule version and bounded time window, then run simulation." />
            ) : (
              <div>
                <div className="kv-grid" style={{ padding: 20 }}>
                  <div className="kv-item">
                    <span className="kv-key">Windows evaluated</span>
                    <span className="kv-val mono">{simResult.windows_evaluated}</span>
                  </div>
                  <div className="kv-item">
                    <span className="kv-key">Matches found</span>
                    <span className="kv-val mono">{simResult.matches_found}</span>
                  </div>
                </div>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Window start</th>
                        <th>Client IP</th>
                        <th className="num">Delta</th>
                        <th>Reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(simResult.sample_matches || []).map((m: any, idx: number) => (
                        <tr key={idx}>
                          <td className="cell-code cell-nowrap text-secondary">{formatUtc(m.window_start)}</td>
                          <td className="cell-code cell-nowrap cell-primary">{m.client_ip}</td>
                          <td className="num cell-nowrap">+{m.score_delta}</td>
                          <td>{m.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>
        </div>
      )}

      {tab === 'schemas' && (
        <section className="panel-flush">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Detector kind</th>
                  <th>Family</th>
                  <th>Required conditions</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {schemas.map((s: any, idx: number) => (
                  <tr key={s.detector_kind || idx}>
                    <td className="cell-code cell-primary">{s.detector_kind}</td>
                    <td>{s.family}</td>
                    <td className="cell-code text-secondary">{(s.required_conditions || []).join(', ')}</td>
                    <td>{s.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {createOpen && (
        <Modal
          title="Create draft rule"
          wide
          onClose={() => setCreateOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>Cancel</button>
              <button type="submit" form="rule-create" className="btn btn-primary" disabled={busy}>Create draft</button>
            </>
          }
        >
          <form id="rule-create" className="form-grid" onSubmit={handleCreateRule}>
            <div className="field">
              <label className="field-label" htmlFor="rc-id">Rule ID</label>
              <input id="rc-id" className="input mono" required placeholder="burst-branch-spike" value={newRule.rule_id} onChange={(e) => setNewRule((p) => ({ ...p, rule_id: e.target.value }))} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="rc-kind">Detector kind</label>
              <select id="rc-kind" className="select mono" value={newRule.detector_kind} onChange={(e) => setNewRule((p) => ({ ...p, detector_kind: e.target.value }))}>
                {schemas.map((s: any) => <option key={s.detector_kind} value={s.detector_kind}>{s.detector_kind}</option>)}
              </select>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="rc-fam">Family</label>
              <input id="rc-fam" className="input" required value={newRule.family} onChange={(e) => setNewRule((p) => ({ ...p, family: e.target.value }))} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="rc-sev">Severity</label>
              <select id="rc-sev" className="select" value={newRule.severity} onChange={(e) => setNewRule((p) => ({ ...p, severity: e.target.value }))}>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="rc-win">Window size</label>
              <input id="rc-win" className="input mono" required value={newRule.window_size} onChange={(e) => setNewRule((p) => ({ ...p, window_size: e.target.value }))} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="rc-cool">Cooldown seconds</label>
              <input id="rc-cool" className="input tabular" type="number" min="0" required value={newRule.cooldown_seconds} onChange={(e) => setNewRule((p) => ({ ...p, cooldown_seconds: e.target.value }))} />
            </div>
            <div className="field form-grid-full">
              <label className="field-label" htmlFor="rc-cond">Conditions (JSON)</label>
              <textarea id="rc-cond" className="textarea code" required value={newRule.conditionsJson} onChange={(e) => setNewRule((p) => ({ ...p, conditionsJson: e.target.value }))} />
            </div>
            <div className="field form-grid-full">
              <label className="field-label" htmlFor="rc-reason">Reason</label>
              <input id="rc-reason" className="input" required value={newRule.reason} onChange={(e) => setNewRule((p) => ({ ...p, reason: e.target.value }))} placeholder="Explain rule intent…" />
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
