import React, { useEffect, useState, useCallback } from 'react';
import { RefreshCw, ArrowRight } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatDurationSeconds, formatRelativeAge, formatUtc } from '../utils/formatters';
import { BarDistributionChart, ErrorBanner, LoadingRows, ScoreBar, StateText } from './UiPrimitives';

export function OverviewView({
  onNavigate,
  onSelectClient,
}: {
  onNavigate: (view: string) => void;
  onSelectClient: (clientId: string) => void;
}) {
  const [health, setHealth] = useState<any>(null);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [clients, setClients] = useState<any[]>([]);
  const [actions, setActions] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [healthRes, alertsRes, clientsRes, actionsRes] = await Promise.all([
        api.system.health(),
        api.alerts.list({ limit: 50 }),
        api.clients.list({ limit: 50 }),
        api.actions.list({ limit: 50 }),
      ]);
      setHealth(healthRes);
      setAlerts(alertsRes.items || []);
      setClients(clientsRes.items || []);
      setActions(actionsRes.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const openAlerts = alerts.filter((a) => a.status === 'open');
  const queuedActions = actions.filter((a) => a.state === 'queued');
  const highRiskClients = [...clients].sort((a, b) => (b.score || 0) - (a.score || 0)).slice(0, 5);

  const severityCounts = [
    { label: 'Critical', value: openAlerts.filter((a) => a.severity === 'critical').length, color: '#b91c1c' },
    { label: 'High', value: openAlerts.filter((a) => a.severity === 'high').length, color: '#dc2626' },
    { label: 'Medium', value: openAlerts.filter((a) => a.severity === 'medium').length, color: '#b45309' },
    { label: 'Low', value: openAlerts.filter((a) => a.severity === 'low').length, color: '#15803d' },
  ];

  const pipelineStages = health?.analysis?.[0]?.per_stage || [];

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">System overview</h1>
          <p className="page-subtitle">
            Engine heartbeat, collection freshness, analysis pipeline stages, and active triage queue.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={loadData} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('events')}>
            Explore events
            <ArrowRight size={14} aria-hidden="true" />
          </button>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={loadData} />

      <div className="kpi-strip" aria-label="Operational summary metrics">
        <div className="kpi-cell">
          <span className="kpi-label">System status</span>
          <span className={`kpi-value ${health?.status === 'ok' ? 'tone-ok' : 'tone-warn'}`}>
            {loading ? '—' : (health?.status || 'unknown').toUpperCase()}
          </span>
          <span className="kpi-meta">
            Database: {health?.component_status?.database || '—'} · Config rev {health?.active_config_revision ?? '—'}
          </span>
        </div>
        <div className="kpi-cell">
          <span className="kpi-label">Open alerts</span>
          <span className={`kpi-value ${openAlerts.length > 0 ? 'tone-danger' : ''}`}>
            {loading ? '—' : openAlerts.length}
          </span>
          <span className="kpi-meta">{alerts.length} total alerts in recent window</span>
        </div>
        <div className="kpi-cell">
          <span className="kpi-label">Tracked clients</span>
          <span className="kpi-value">{loading ? '—' : clients.length}</span>
          <span className="kpi-meta">{clients.filter((c) => c.score >= 300).length} clients with score ≥ 300</span>
        </div>
        <div className="kpi-cell">
          <span className="kpi-label">Queued actions</span>
          <span className={`kpi-value ${queuedActions.length > 0 ? 'tone-warn' : ''}`}>
            {loading ? '—' : queuedActions.length}
          </span>
          <span className="kpi-meta">Known gaps: {health?.known_gaps ?? 0}</span>
        </div>
      </div>

      <div className="grid-asymmetric">
        <section className="panel-flush">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Analysis pipeline stages</h2>
              <p className="panel-description">
                Watermark freshness and backlog from <span className="mono">/api/v1/system/health</span>
              </p>
            </div>
            <span className="meta-line" style={{ whiteSpace: 'nowrap', flexShrink: 0 }}>
              Engine seen {formatRelativeAge(health?.engine_seen_at)}
            </span>
          </div>
          {loading ? (
            <LoadingRows rows={6} />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Stage</th>
                    <th>Watermark</th>
                    <th className="num">Backlog</th>
                    <th className="num">Freshness</th>
                    <th>Last failure</th>
                  </tr>
                </thead>
                <tbody>
                  {pipelineStages.map((stage: any) => (
                    <tr key={stage.name}>
                      <td className="cell-primary" style={{ textTransform: 'capitalize' }}>
                        {stage.name}
                      </td>
                      <td className="cell-code text-secondary">{formatUtc(stage.watermark)}</td>
                      <td className="num">{stage.backlog}</td>
                      <td className="num">{formatDurationSeconds(stage.freshness_seconds)}</td>
                      <td className="text-muted">{stage.last_failure || stage.error_code || 'None'}</td>
                    </tr>
                  ))}
                  {!pipelineStages.length && (
                    <tr>
                      <td colSpan={5} className="text-muted" style={{ padding: 24, textAlign: 'center' }}>
                        No pipeline stage metrics reported.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Open alerts by severity</h2>
              <p className="panel-description">Distribution of active unclosed detections</p>
            </div>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigate('alerts')}>
              View all
            </button>
          </div>
          <BarDistributionChart data={severityCounts} ariaLabel="Open alerts grouped by severity" />
          <div className="divider-top stack-sm">
            <div className="panel-title" style={{ fontSize: 13.5 }}>Collection jobs & source freshness</div>
            {(health?.jobs || []).map((job: any, i: number) => {
              const sourceMeta = (health?.source_freshness || []).find((s: any) => s.source_id === job.source_id);
              const sourceLabel = sourceMeta?.name || job.source_id.slice(-8);
              return (
                <div key={i} className="meta-line" style={{ justifyContent: 'space-between', padding: '4px 0' }}>
                  <span>
                    <strong style={{ color: 'var(--text-primary)' }}>{job.job_name}</strong> ·{' '}
                    <span className="mono">{sourceLabel}</span>
                  </span>
                  <span>
                    <StateText value={job.status} /> · {formatRelativeAge(job.last_success_at)}
                  </span>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      <section className="panel-flush">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Highest-risk clients</h2>
            <p className="panel-description">Select any client to open summary, risk history, domains, and timeline.</p>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigate('clients')}>
            Full inventory
          </button>
        </div>
        {loading ? (
          <LoadingRows rows={5} />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Client IP</th>
                  <th>Hostname</th>
                  <th>Alert state</th>
                  <th>Collection</th>
                  <th>Last seen</th>
                  <th className="num">Risk score</th>
                </tr>
              </thead>
              <tbody>
                {highRiskClients.map((client) => (
                  <tr
                    key={client.id}
                    className="clickable"
                    onClick={() => onSelectClient(client.id)}
                  >
                    <td className="cell-code cell-primary">{client.ip}</td>
                    <td>{client.hostname || '—'}</td>
                    <td><StateText value={client.alert_state} /></td>
                    <td><StateText value={client.collection_health} /></td>
                    <td className="text-muted">{formatRelativeAge(client.last_seen)}</td>
                    <td className="num"><ScoreBar score={client.score} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
