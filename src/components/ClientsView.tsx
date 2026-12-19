import React, { useEffect, useState, useCallback } from 'react';
import { ArrowLeft, Search, RefreshCw } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatConfidence, formatRelativeAge, formatUtc } from '../utils/formatters';
import { EmptyState, ErrorBanner, LoadingRows, RiskLineChart, ScoreBar, StateText } from './UiPrimitives';

export function ClientsView({
  selectedClientId,
  onSelectClient,
}: {
  selectedClientId: string | null;
  onSelectClient: (clientId: string | null) => void;
}) {
  if (selectedClientId) {
    return <ClientDetailPanel clientId={selectedClientId} onBack={() => onSelectClient(null)} />;
  }
  return <ClientsInventory onSelectClient={onSelectClient} />;
}

function ClientsInventory({ onSelectClient }: { onSelectClient: (id: string) => void }) {
  const [hostname, setHostname] = useState('');
  const [alertState, setAlertState] = useState('');
  const [baseline, setBaseline] = useState('');
  const [health, setHealth] = useState('');
  const [scoreMin, setScoreMin] = useState('');
  const [items, setItems] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);

  const loadClients = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.clients.list({
        hostname: hostname || undefined,
        alert_state: alertState || undefined,
        baseline_readiness: baseline || undefined,
        collection_health: health || undefined,
        score_min: scoreMin !== '' ? Number(scoreMin) : undefined,
        limit: 100,
      });
      setItems(res.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [hostname, alertState, baseline, health, scoreMin]);

  useEffect(() => {
    loadClients();
  }, [loadClients]);

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Clients inventory</h1>
          <p className="page-subtitle">
            Observed DNS clients with risk scores, confidence ratings, baseline readiness, and collection health.
          </p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadClients} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" />
          Refresh
        </button>
      </div>

      <div className="filter-bar">
        <div className="field field-grow">
          <label className="field-label" htmlFor="cl-host">Hostname or IP</label>
          <input
            id="cl-host"
            className="input"
            placeholder="Search hostname or IP…"
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
          />
        </div>
        <div className="field" style={{ width: 140 }}>
          <label className="field-label" htmlFor="cl-alert">Alert state</label>
          <select id="cl-alert" className="select" value={alertState} onChange={(e) => setAlertState(e.target.value)}>
            <option value="">All</option>
            <option value="open">Open</option>
            <option value="closed">Closed</option>
            <option value="none">None</option>
          </select>
        </div>
        <div className="field" style={{ width: 145 }}>
          <label className="field-label" htmlFor="cl-baseline">Baseline</label>
          <select id="cl-baseline" className="select" value={baseline} onChange={(e) => setBaseline(e.target.value)}>
            <option value="">All</option>
            <option value="ready">Ready</option>
            <option value="insufficient">Insufficient</option>
          </select>
        </div>
        <div className="field" style={{ width: 145 }}>
          <label className="field-label" htmlFor="cl-health">Collection</label>
          <select id="cl-health" className="select" value={health} onChange={(e) => setHealth(e.target.value)}>
            <option value="">All</option>
            <option value="healthy">Healthy</option>
            <option value="stale">Stale</option>
            <option value="error">Error</option>
          </select>
        </div>
        <div className="field" style={{ width: 110 }}>
          <label className="field-label" htmlFor="cl-score">Min score</label>
          <input
            id="cl-score"
            className="input tabular"
            type="number"
            min="0"
            max="1000"
            placeholder="0"
            value={scoreMin}
            onChange={(e) => setScoreMin(e.target.value)}
          />
        </div>
        <button type="button" className="btn btn-primary" onClick={loadClients}>
          <Search size={14} aria-hidden="true" />
          Filter
        </button>
      </div>

      <ErrorBanner error={error} onRetry={loadClients} />

      <section className="panel-flush">
        {loading ? (
          <LoadingRows rows={6} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No clients match these filters"
            description="Try clearing the hostname search or lowering the minimum risk score."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Client IP</th>
                  <th>Hostname</th>
                  <th>Alert state</th>
                  <th>Baseline</th>
                  <th>Collection</th>
                  <th className="num">Confidence</th>
                  <th className="num">Gaps</th>
                  <th>Last seen</th>
                  <th className="num">Risk score</th>
                </tr>
              </thead>
              <tbody>
                {items.map((c) => (
                  <tr key={c.id} className="clickable" onClick={() => onSelectClient(c.id)}>
                    <td className="cell-code cell-primary">{c.ip}</td>
                    <td>{c.hostname || '—'}</td>
                    <td><StateText value={c.alert_state} /></td>
                    <td><StateText value={c.baseline_readiness} /></td>
                    <td><StateText value={c.collection_health} /></td>
                    <td className="num">{formatConfidence(c.confidence)}</td>
                    <td className="num">{c.gap_count}</td>
                    <td className="text-muted">{formatRelativeAge(c.last_seen)}</td>
                    <td className="num"><ScoreBar score={c.score} /></td>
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

function ClientDetailPanel({ clientId, onBack }: { clientId: string; onBack: () => void }) {
  const [tab, setTab] = useState<'overview' | 'timeline' | 'events' | 'domains' | 'alerts'>('overview');
  const [client, setClient] = useState<any>(null);
  const [summary, setSummary] = useState<any>(null);
  const [risk, setRisk] = useState<any[]>([]);
  const [metrics, setMetrics] = useState<any[]>([]);
  const [events, setEvents] = useState<any[]>([]);
  const [domains, setDomains] = useState<any[]>([]);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [c, sum, r, m, ev, dom, al, tl] = await Promise.all([
        api.clients.get(clientId),
        api.clients.summary(clientId),
        api.clients.risk(clientId, { limit: 50 }),
        api.clients.metrics(clientId, { limit: 20 }),
        api.clients.events(clientId, { limit: 50 }),
        api.clients.domains(clientId, { limit: 50 }),
        api.clients.alerts(clientId, { limit: 50 }),
        api.clients.timeline(clientId, { limit: 50 }),
      ]);
      setClient(c);
      setSummary(sum);
      setRisk(r.items || []);
      setMetrics(m.items || []);
      setEvents(ev.items || []);
      setDomains(dom.items || []);
      setAlerts(al.items || []);
      setTimeline(tl.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [clientId]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <button type="button" className="link-btn" onClick={onBack} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, marginBottom: 6, fontSize: 13 }}>
            <ArrowLeft size={14} aria-hidden="true" />
            Back to clients
          </button>
          <h1 className="page-title mono">{client?.ip || 'Client detail'}</h1>
          <div className="meta-line" style={{ marginTop: 4 }}>
            <span>{client?.hostname || 'Unresolved hostname'}</span>
            <span className="meta-sep">·</span>
            <span className="mono">{clientId}</span>
            <span className="meta-sep">·</span>
            <span>Last seen {formatRelativeAge(client?.last_seen)}</span>
          </div>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadAll} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" />
          Refresh
        </button>
      </div>

      <ErrorBanner error={error} onRetry={loadAll} />

      <div className="kpi-strip">
        <div className="kpi-cell">
          <span className="kpi-label">Risk score</span>
          <span className={`kpi-value ${(summary?.score ?? 0) >= 300 ? 'tone-danger' : 'tone-ok'}`}>
            {loading ? '—' : summary?.score ?? '—'}
          </span>
          <span className="kpi-meta">Confidence {formatConfidence(summary?.confidence)}</span>
        </div>
        <div className="kpi-cell">
          <span className="kpi-label">Baseline readiness</span>
          <span className="kpi-value" style={{ fontSize: 20, textTransform: 'capitalize' }}>
            {summary?.baseline_readiness || '—'}
          </span>
          <span className="kpi-meta">First seen {formatUtc(client?.first_seen)}</span>
        </div>
        <div className="kpi-cell">
          <span className="kpi-label">Collection health</span>
          <span className="kpi-value" style={{ fontSize: 20, textTransform: 'capitalize' }}>
            {summary?.collection_health || '—'}
          </span>
          <span className="kpi-meta">{summary?.gap_count ?? 0} known gaps</span>
        </div>
        <div className="kpi-cell">
          <span className="kpi-label">Client alerts</span>
          <span className="kpi-value">{alerts.length}</span>
          <span className="kpi-meta">{alerts.filter((a) => a.status === 'open').length} currently open</span>
        </div>
      </div>

      <div className="tab-bar" role="tablist" aria-label="Client investigation sections">
        {[
          { id: 'overview', label: 'Risk & metrics' },
          { id: 'timeline', label: `Timeline (${timeline.length})` },
          { id: 'domains', label: `Domains (${domains.length})` },
          { id: 'events', label: `Events (${events.length})` },
          { id: 'alerts', label: `Alerts (${alerts.length})` },
        ].map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={tab === item.id}
            className={`tab-btn${tab === item.id ? ' active' : ''}`}
            onClick={() => setTab(item.id as any)}
          >
            {item.label}
          </button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="grid-asymmetric">
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Risk score history</h2>
                <p className="panel-description">Evaluated score progression over recent windows</p>
              </div>
            </div>
            {loading ? <LoadingRows rows={4} /> : <RiskLineChart points={risk} />}
          </section>

          <section className="panel-flush">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Windowed metrics</h2>
                <p className="panel-description">Per-client telemetry aggregations</p>
              </div>
            </div>
            {loading ? (
              <LoadingRows rows={3} />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Window</th>
                      <th className="num">Queries</th>
                      <th className="num">Domains</th>
                      <th className="num">NXDOMAIN</th>
                      <th className="num">TXT</th>
                    </tr>
                  </thead>
                  <tbody>
                    {metrics.map((m, i) => (
                      <tr key={i}>
                        <td className="mono cell-primary">{m.window}</td>
                        <td className="num">{m.total_queries}</td>
                        <td className="num">{m.unique_domains}</td>
                        <td className="num">{Math.round((m.nxdomain_ratio || 0) * 100)}%</td>
                        <td className="num">{m.txt_queries}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {tab === 'timeline' && (
        <section className="panel">
          <h2 className="panel-title" style={{ marginBottom: 12 }}>Unified observed & inferred timeline</h2>
          {timeline.length === 0 ? (
            <EmptyState title="No timeline entries" description="No events or correlated alerts recorded in this window." />
          ) : (
            <div className="timeline-list">
              {timeline.map((item, idx) => (
                <div key={idx} className="timeline-item">
                  <div className="timeline-time">{formatUtc(item.timestamp)}</div>
                  <div>
                    <div className="timeline-title">{item.title}</div>
                    <div className="meta-line" style={{ marginTop: 2 }}>
                      <StateText value={item.kind} label={item.provenance} />
                      <span className="meta-sep">·</span>
                      <span>{item.detail}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {tab === 'domains' && (
        <section className="panel-flush">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Domain</th>
                  <th>Type</th>
                  <th className="num">Queries</th>
                  <th className="num">NXDOMAIN</th>
                  <th className="num">Max risk</th>
                </tr>
              </thead>
              <tbody>
                {domains.map((d) => (
                  <tr key={d.domain}>
                    <td className="cell-code cell-primary">{d.domain}</td>
                    <td className="mono">{d.last_type}</td>
                    <td className="num">{d.query_count}</td>
                    <td className="num">{d.nxdomain_count}</td>
                    <td className="num"><ScoreBar score={d.max_risk} /></td>
                  </tr>
                ))}
                {!domains.length && (
                  <tr>
                    <td colSpan={5} style={{ padding: 24, textAlign: 'center' }} className="text-muted">No domain activity recorded.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === 'events' && (
        <section className="panel-flush">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Query time</th>
                  <th>Domain</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Reply</th>
                  <th className="num">Risk</th>
                </tr>
              </thead>
              <tbody>
                {events.map((e) => (
                  <tr key={e.event_key}>
                    <td className="cell-code text-secondary">{formatUtc(e.query_time)}</td>
                    <td className="cell-code cell-primary">{e.domain}</td>
                    <td className="mono">{e.type}</td>
                    <td><StateText value={e.status} label={e.status} /></td>
                    <td className="cell-code text-secondary">{e.reply}</td>
                    <td className="num"><ScoreBar score={e.risk_score} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === 'alerts' && (
        <section className="panel-flush">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th className="num">Score</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <div className="cell-primary mono">{a.rule_id}</div>
                      <div className="cell-sub">{a.summary}</div>
                    </td>
                    <td><StateText value={a.severity} /></td>
                    <td><StateText value={a.status} /></td>
                    <td className="cell-code text-secondary">{formatUtc(a.created_at)}</td>
                    <td className="num"><ScoreBar score={a.score} /></td>
                  </tr>
                ))}
                {!alerts.length && (
                  <tr>
                    <td colSpan={5} style={{ padding: 24, textAlign: 'center' }} className="text-muted">No alerts attributed to this client.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
