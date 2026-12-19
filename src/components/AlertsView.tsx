import React, { useEffect, useState, useCallback } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatUtc } from '../utils/formatters';
import { validateReason } from '../utils/validators';
import { EmptyState, ErrorBanner, LoadingRows, Modal, ScoreBar, StateText } from './UiPrimitives';

export function AlertsView({
  userRole,
  onSelectClient,
  onNotify,
}: {
  userRole: 'admin' | 'operator';
  onSelectClient: (clientId: string) => void;
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [items, setItems] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);

  const [patchTarget, setPatchTarget] = useState<any>(null);
  const [patchStatus, setPatchStatus] = useState('closed');
  const [patchReason, setPatchReason] = useState('');
  const [patchError, setPatchError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [feedbackTarget, setFeedbackTarget] = useState<any>(null);
  const [fbLabel, setFbLabel] = useState('true_positive');
  const [fbReason, setFbReason] = useState('');
  const [fbError, setFbError] = useState<string | null>(null);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.alerts.list({
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
        limit: 100,
      });
      setItems(res.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [statusFilter, severityFilter]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  async function submitPatch(e: React.FormEvent) {
    e.preventDefault();
    if (!patchTarget) return;
    const errMsg = validateReason(patchReason, 3);
    if (errMsg) {
      setPatchError(errMsg);
      return;
    }
    setSubmitting(true);
    setPatchError(null);
    try {
      await api.alerts.patch(patchTarget.id, {
        revision: patchTarget.revision,
        status: patchStatus,
        reason: patchReason.trim(),
      });
      onNotify('ok', 'Alert updated', `Set ${patchTarget.rule_id} to ${patchStatus}.`);
      setPatchTarget(null);
      setPatchReason('');
      loadAlerts();
    } catch (err: any) {
      setPatchError(err?.message || 'Failed to update alert.');
    } finally {
      setSubmitting(false);
    }
  }

  async function submitFeedback(e: React.FormEvent) {
    e.preventDefault();
    if (!feedbackTarget) return;
    const errMsg = validateReason(fbReason, 1);
    if (errMsg) {
      setFbError(errMsg);
      return;
    }
    setSubmitting(true);
    setFbError(null);
    try {
      await api.alerts.feedback(feedbackTarget.id, {
        label: fbLabel,
        reason: fbReason.trim(),
      });
      onNotify('ok', 'Feedback recorded', `Labeled alert as ${fbLabel.replace('_', ' ')}.`);
      setFeedbackTarget(null);
      setFbReason('');
      loadAlerts();
    } catch (err: any) {
      setFbError(err?.message || 'Failed to submit feedback.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Alerts</h1>
          <p className="page-subtitle">
            Review detector alerts, submit analyst feedback, and manage triage state with optimistic revisions.
          </p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadAlerts} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" />
          Refresh
        </button>
      </div>

      <div className="filter-bar">
        <div className="field">
          <span className="field-label">Status</span>
          <div className="segmented" role="tablist" aria-label="Filter alerts by status">
            {[
              { id: '', label: 'All' },
              { id: 'open', label: 'Open' },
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
        <div className="field" style={{ width: 160 }}>
          <label className="field-label" htmlFor="al-sev">Severity</label>
          <select id="al-sev" className="select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={loadAlerts} />

      <section className="panel-flush">
        {loading ? (
          <LoadingRows rows={6} />
        ) : items.length === 0 ? (
          <EmptyState title="No alerts found" description="No detector alerts match the selected status and severity." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule & summary</th>
                  <th>Client</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Feedback</th>
                  <th>Created</th>
                  <th className="num">Score</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((alert) => (
                  <tr key={alert.id}>
                    <td>
                      <div className="cell-primary mono">
                        {alert.rule_id} <span className="text-muted" style={{ fontWeight: 400 }}>v{alert.rule_version}</span>
                      </div>
                      <div className="cell-sub">{alert.summary || alert.reason || `Revision ${alert.revision}`}</div>
                    </td>
                    <td>
                      <button type="button" className="link-btn mono" onClick={() => onSelectClient(alert.client_id)}>
                        {alert.client_ip || alert.client_id?.slice(0, 8)}
                      </button>
                    </td>
                    <td><StateText value={alert.severity} /></td>
                    <td>
                      <StateText value={alert.status} />
                      <div className="cell-sub mono">rev {alert.revision}</div>
                    </td>
                    <td>
                      {alert.feedback?.length ? (
                        <StateText value={alert.feedback[alert.feedback.length - 1].label} />
                      ) : (
                        <span className="text-muted">None</span>
                      )}
                    </td>
                    <td className="cell-code text-secondary">{formatUtc(alert.created_at)}</td>
                    <td className="num"><ScoreBar score={alert.score} /></td>
                    <td>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => {
                            setFeedbackTarget(alert);
                            setFbLabel('true_positive');
                            setFbReason('');
                            setFbError(null);
                          }}
                        >
                          Feedback
                        </button>
                        {userRole === 'admin' && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => {
                              setPatchTarget(alert);
                              setPatchStatus(alert.status === 'open' ? 'closed' : 'open');
                              setPatchReason('');
                              setPatchError(null);
                            }}
                          >
                            Update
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

      {patchTarget && (
        <Modal
          title="Update alert status"
          subtitle={`${patchTarget.rule_id} · revision ${patchTarget.revision}`}
          onClose={() => setPatchTarget(null)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setPatchTarget(null)}>Cancel</button>
              <button type="submit" form="alert-patch-form" className="btn btn-primary" disabled={submitting}>
                {submitting ? 'Saving…' : 'Save update'}
              </button>
            </>
          }
        >
          <form id="alert-patch-form" className="stack-md" onSubmit={submitPatch}>
            {patchError && <ErrorBanner error={patchError} />}
            <div className="field">
              <label className="field-label" htmlFor="patch-status">New status</label>
              <select id="patch-status" className="select" value={patchStatus} onChange={(e) => setPatchStatus(e.target.value)}>
                <option value="open">open</option>
                <option value="closed">closed</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="patch-reason">Reason</label>
              <textarea
                id="patch-reason"
                className="textarea"
                placeholder="Document triage outcome…"
                value={patchReason}
                onChange={(e) => setPatchReason(e.target.value)}
                required
              />
            </div>
          </form>
        </Modal>
      )}

      {feedbackTarget && (
        <Modal
          title="Submit analyst feedback"
          subtitle={`${feedbackTarget.rule_id} · ${feedbackTarget.client_ip || feedbackTarget.id}`}
          onClose={() => setFeedbackTarget(null)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setFeedbackTarget(null)}>Cancel</button>
              <button type="submit" form="alert-fb-form" className="btn btn-primary" disabled={submitting}>
                {submitting ? 'Submitting…' : 'Submit feedback'}
              </button>
            </>
          }
        >
          <form id="alert-fb-form" className="stack-md" onSubmit={submitFeedback}>
            {fbError && <ErrorBanner error={fbError} />}
            <div className="field">
              <label className="field-label" htmlFor="fb-label">Classification label</label>
              <select id="fb-label" className="select" value={fbLabel} onChange={(e) => setFbLabel(e.target.value)}>
                <option value="true_positive">true_positive</option>
                <option value="false_positive">false_positive</option>
                <option value="benign">benign</option>
                <option value="needs_investigation">needs_investigation</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="fb-reason">Analyst rationale</label>
              <textarea
                id="fb-reason"
                className="textarea"
                placeholder="Explain why this alert matches this classification…"
                value={fbReason}
                onChange={(e) => setFbReason(e.target.value)}
                required
              />
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
