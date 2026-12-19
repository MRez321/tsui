import React, { useEffect, useState, useCallback } from 'react';
import { RefreshCw, Search } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatUtc, truncateMiddle } from '../utils/formatters';
import { EmptyState, ErrorBanner, LoadingRows, StateText } from './UiPrimitives';

export function DomainsView({
  onInspectDomainEvents,
}: {
  onInspectDomainEvents: (domain: string) => void;
}) {
  const [name, setName] = useState('');
  const [items, setItems] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.domains.list({ name: name || undefined, limit: 100 });
      setItems(res.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [name]);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Domains</h1>
          <p className="page-subtitle">Catalog of observed DNS names with registrable domain, suffix, and reverse flags.</p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={load} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" />
          Refresh
        </button>
      </div>

      <form
        className="filter-bar"
        onSubmit={(e) => {
          e.preventDefault();
          load();
        }}
      >
        <div className="field field-grow">
          <label className="field-label" htmlFor="dom-search">Domain name or prefix</label>
          <input
            id="dom-search"
            className="input mono"
            placeholder="Search domains…"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <button type="submit" className="btn btn-primary">
          <Search size={14} aria-hidden="true" />
          Search
        </button>
      </form>

      <ErrorBanner error={error} onRetry={load} />

      <section className="panel-flush">
        {loading ? (
          <LoadingRows rows={6} />
        ) : items.length === 0 ? (
          <EmptyState title="No domains found" description="Try another prefix or clear the search input." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Domain name</th>
                  <th>Registrable domain</th>
                  <th>Suffix</th>
                  <th>Reverse DNS</th>
                  <th>First seen</th>
                  <th>Last seen</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {items.map((d) => (
                  <tr key={d.id}>
                    <td className="cell-code cell-primary">{d.name}</td>
                    <td className="cell-code text-secondary">{d.registrable_domain}</td>
                    <td className="mono">{d.suffix}</td>
                    <td>{d.is_reverse ? 'Yes (PTR)' : 'No'}</td>
                    <td className="cell-code text-secondary">{formatUtc(d.first_seen)}</td>
                    <td className="cell-code text-secondary">{formatUtc(d.last_seen)}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => onInspectDomainEvents(d.name)}
                      >
                        View events
                      </button>
                    </td>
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

export function ThreatIntelView() {
  const [tab, setTab] = useState<'indicators' | 'feeds'>('indicators');
  const [feedId, setFeedId] = useState('');
  const [kind, setKind] = useState('');
  const [value, setValue] = useState('');
  const [feeds, setFeeds] = useState<any[]>([]);
  const [indicators, setIndicators] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [fRes, iRes] = await Promise.all([
        api.threatIntel.feeds(),
        api.threatIntel.list({
          feed_id: feedId || undefined,
          kind: kind || undefined,
          value: value || undefined,
          limit: 100,
        }),
      ]);
      setFeeds(fRes.items || []);
      setIndicators(iRes.items || []);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [feedId, kind, value]);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Threat intelligence</h1>
          <p className="page-subtitle">Inspect feed synchronization runs and active IOC indicators with trust scores.</p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={load} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" />
          Refresh
        </button>
      </div>

      <div className="tab-bar" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'indicators'}
          className={`tab-btn${tab === 'indicators' ? ' active' : ''}`}
          onClick={() => setTab('indicators')}
        >
          Indicators ({indicators.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'feeds'}
          className={`tab-btn${tab === 'feeds' ? ' active' : ''}`}
          onClick={() => setTab('feeds')}
        >
          Feed runs ({feeds.length})
        </button>
      </div>

      <ErrorBanner error={error} onRetry={load} />

      {tab === 'indicators' ? (
        <>
          <div className="filter-bar">
            <div className="field field-grow">
              <label className="field-label" htmlFor="ti-val">Indicator value</label>
              <input
                id="ti-val"
                className="input mono"
                placeholder="darkedge.test or IP…"
                value={value}
                onChange={(e) => setValue(e.target.value)}
              />
            </div>
            <div className="field" style={{ width: 150 }}>
              <label className="field-label" htmlFor="ti-kind">Kind</label>
              <select id="ti-kind" className="select" value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="">All</option>
                <option value="domain">domain</option>
                <option value="ip">ip</option>
              </select>
            </div>
            <div className="field" style={{ width: 220 }}>
              <label className="field-label" htmlFor="ti-feed">Feed</label>
              <select id="ti-feed" className="select" value={feedId} onChange={(e) => setFeedId(e.target.value)}>
                <option value="">All feeds</option>
                {feeds.map((f) => (
                  <option key={f.id} value={f.id}>{f.name || f.id}</option>
                ))}
              </select>
            </div>
            <button type="button" className="btn btn-primary" onClick={load}>
              <Search size={14} aria-hidden="true" />
              Filter
            </button>
          </div>

          <section className="panel-flush">
            {loading ? (
              <LoadingRows rows={5} />
            ) : indicators.length === 0 ? (
              <EmptyState title="No indicators found" description="No threat intelligence indicators match your filters." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Value</th>
                      <th>Kind</th>
                      <th>Severity</th>
                      <th className="num">Trust</th>
                      <th>State</th>
                      <th>Expires</th>
                    </tr>
                  </thead>
                  <tbody>
                    {indicators.map((ioc) => (
                      <tr key={ioc.id}>
                        <td className="cell-code cell-primary">{ioc.value}</td>
                        <td className="mono">{ioc.kind}</td>
                        <td><StateText value={ioc.severity} /></td>
                        <td className="num">{Math.round((ioc.trust || 0) * 100)}%</td>
                        <td><StateText value={ioc.revoked ? 'revoked' : 'active'} /></td>
                        <td className="cell-code text-secondary">{formatUtc(ioc.expires_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      ) : (
        <section className="panel-flush">
          {loading ? (
            <LoadingRows rows={4} />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Feed name</th>
                    <th>Status</th>
                    <th>Snapshot hash</th>
                    <th className="num">Total</th>
                    <th className="num">Delta</th>
                    <th>Error category</th>
                    <th>Last run</th>
                  </tr>
                </thead>
                <tbody>
                  {feeds.map((f) => (
                    <tr key={f.id}>
                      <td className="cell-primary mono">{f.name || f.id}</td>
                      <td><StateText value={f.status} /></td>
                      <td className="cell-code text-secondary">{truncateMiddle(f.snapshot_hash)}</td>
                      <td className="num">{f.indicator_count ?? '—'}</td>
                      <td className="num">+{f.added_count ?? 0} / -{f.removed_count ?? 0}</td>
                      <td className="text-muted">{f.error_category || 'None'}</td>
                      <td className="cell-code text-secondary">{formatUtc(f.ran_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
