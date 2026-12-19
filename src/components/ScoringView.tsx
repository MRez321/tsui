import React, { useEffect, useState, useCallback } from 'react';
import { Plus, RefreshCw } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatUtc, truncateMiddle } from '../utils/formatters';
import { validateReason, validateScoringWeights } from '../utils/validators';
import { ErrorBanner, LoadingRows, Modal, StateText } from './UiPrimitives';

const DEFAULT_WEIGHTS: Record<string, number> = {
  threat_intel: 250,
  exfiltration: 220,
  c2: 200,
  dga: 150,
  resolution: 100,
  volume: 80,
};

export function ScoringView({
  userRole,
  onNotify,
}: {
  userRole: 'admin' | 'operator';
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [revisions, setRevisions] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const [createOpen, setCreateOpen] = useState(false);
  const [weights, setWeights] = useState<Record<string, number>>(DEFAULT_WEIGHTS);
  const [halfLife, setHalfLife] = useState('60');
  const [reason, setReason] = useState('');

  const weightCheck = validateScoringWeights(weights);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.scoring.list({ limit: 100 });
      setRevisions(res.items || []);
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
    if (!weightCheck.valid) return onNotify('error', 'Weight sum error', weightCheck.error || '');
    const rErr = validateReason(reason);
    if (rErr) return onNotify('error', 'Validation error', rErr);
    setBusy(true);
    try {
      await api.scoring.create({
        payload: {
          weights,
          decay_half_life_minutes: Number(halfLife) || 60,
          same_family_mode: 'decayed_max',
        },
        reason: reason.trim(),
      });
      onNotify('ok', 'Scoring draft created', 'Family weights validated at 1000.');
      setCreateOpen(false);
      setReason('');
      load();
    } catch (err: any) {
      onNotify('error', 'Create failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleAction(rev: any, action: 'activate' | 'archive') {
    setBusy(true);
    try {
      const payload = {
        expected_hash: rev.content_hash,
        reason: `${action} scoring revision via console`,
      };
      if (action === 'activate') await api.scoring.activate(rev.id, payload);
      else await api.scoring.archive(rev.id, payload);
      onNotify('ok', `Revision ${action}d`, `Scoring revision ${rev.revision_number || rev.id.slice(0, 8)} updated.`);
      load();
    } catch (err: any) {
      onNotify('error', `Could not ${action}`, err?.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Scoring configuration</h1>
          <p className="page-subtitle">
            Manage immutable scoring revisions. Family weights must total 1000; same-family signals use decayed maximum.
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
              New draft revision
            </button>
          )}
        </div>
      </div>

      <ErrorBanner error={error} onRetry={load} />

      {loading ? (
        <div className="panel"><LoadingRows rows={4} /></div>
      ) : (
        <div className="stack-md">
          {revisions.map((rev) => {
            const w: Record<string, number> = rev.payload?.weights || {};
            return (
              <section key={rev.id} className="panel stack-md">
                <div className="page-header">
                  <div>
                    <h2 className="panel-title">
                      Revision {rev.revision_number ?? rev.id.slice(0, 8)}
                    </h2>
                    <div className="meta-line" style={{ marginTop: 2 }}>
                      <StateText value={rev.state} />
                      <span className="meta-sep">·</span>
                      <span className="mono">{truncateMiddle(rev.content_hash)}</span>
                      <span className="meta-sep">·</span>
                      <span>{formatUtc(rev.created_at)}</span>
                      <span className="meta-sep">·</span>
                      <span>Half-life {rev.payload?.decay_half_life_minutes ?? 60}m</span>
                    </div>
                  </div>
                  {userRole === 'admin' && rev.state === 'draft' && (
                    <div className="row-actions">
                      <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => handleAction(rev, 'activate')}>
                        Activate
                      </button>
                      <button type="button" className="btn btn-danger btn-sm" disabled={busy} onClick={() => handleAction(rev, 'archive')}>
                        Archive
                      </button>
                    </div>
                  )}
                </div>
                <p className="field-hint">{rev.reason}</p>
                <div className="stack-sm">
                  {Object.entries(w).map(([family, value]) => (
                    <div key={family} className="weight-row">
                      <span className="mono" style={{ fontSize: 12.5 }}>{family}</span>
                      <div className="weight-bar-track" aria-hidden="true">
                        <div className="weight-bar-fill" style={{ width: `${Math.min(100, (Number(value) / 400) * 100)}%` }} />
                      </div>
                      <span className="mono tabular text-right">{value}</span>
                    </div>
                  ))}
                </div>
              </section>
            );
          })}
        </div>
      )}

      {createOpen && (
        <Modal
          title="Create scoring revision draft"
          subtitle="Adjust family weights so they sum to exactly 1000."
          onClose={() => setCreateOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>Cancel</button>
              <button type="submit" form="sc-create" className="btn btn-primary" disabled={busy || !weightCheck.valid}>
                Create draft
              </button>
            </>
          }
        >
          <form id="sc-create" className="stack-md" onSubmit={handleCreate}>
            <div className={`total-meter ${weightCheck.valid ? 'valid' : 'invalid'}`}>
              <span>Family weight total</span>
              <strong className="mono tabular">{weightCheck.total} / 1000</strong>
            </div>
            {Object.entries(weights).map(([family, value]) => (
              <div key={family} className="weight-row">
                <label className="field-label mono" htmlFor={`w-${family}`}>{family}</label>
                <div className="weight-bar-track" aria-hidden="true">
                  <div className="weight-bar-fill" style={{ width: `${Math.min(100, (Number(value) / 400) * 100)}%` }} />
                </div>
                <input
                  id={`w-${family}`}
                  className="input mono tabular"
                  style={{ minHeight: 32, padding: '4px 8px', textAlign: 'right' }}
                  type="number"
                  min="0"
                  max="1000"
                  value={value}
                  onChange={(e) => setWeights((prev) => ({ ...prev, [family]: parseInt(e.target.value, 10) || 0 }))}
                />
              </div>
            ))}
            <div className="field">
              <label className="field-label" htmlFor="sc-half">Decay half-life (minutes)</label>
              <input id="sc-half" className="input tabular" type="number" min="1" max="1440" value={halfLife} onChange={(e) => setHalfLife(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="sc-reason">Reason</label>
              <textarea id="sc-reason" className="textarea" required value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Explain weight adjustment…" />
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
