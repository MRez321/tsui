import React, { useMemo, useState } from 'react';
import { Send } from 'lucide-react';
import { ROUTE_CATALOG } from '../api/routeCatalog';
import { api } from '../api/threatSentinelApi';
import { safeJsonParse } from '../utils/validators';
import { ErrorBanner } from './UiPrimitives';

export function ApiExplorerView() {
  const [search, setSearch] = useState('');
  const [tagFilter, setTagFilter] = useState('');
  const [selected, setSelected] = useState(ROUTE_CATALOG[3]); // /api/v1/system/health
  const [resolvedPath, setResolvedPath] = useState(ROUTE_CATALOG[3].path);
  const [queryJson, setQueryJson] = useState('{}');
  const [bodyJson, setBodyJson] = useState('{}');
  const [responseOut, setResponseOut] = useState<string>('');
  const [error, setError] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const tags = useMemo(() => Array.from(new Set(ROUTE_CATALOG.map((r) => r.tag))), []);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return ROUTE_CATALOG.filter((r) => {
      if (tagFilter && r.tag !== tagFilter) return false;
      if (!q) return true;
      return r.path.toLowerCase().includes(q) || r.summary.toLowerCase().includes(q) || r.method.toLowerCase().includes(q);
    });
  }, [search, tagFilter]);

  function selectRoute(route: (typeof ROUTE_CATALOG)[number]) {
    setSelected(route);
    setResolvedPath(route.path);
    setQueryJson('{}');
    setBodyJson('{}');
    setResponseOut('');
    setError(null);
  }

  async function handleRun(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const parsedQ = safeJsonParse<Record<string, unknown>>(queryJson || '{}');
    if (!parsedQ.ok) return setError({ message: `Invalid query JSON: ${parsedQ.error}` });
    let bodyVal: unknown = undefined;
    if (['POST', 'PATCH', 'PUT', 'DELETE'].includes(selected.method)) {
      const parsedB = safeJsonParse(bodyJson || '{}');
      if (!parsedB.ok) return setError({ message: `Invalid body JSON: ${parsedB.error}` });
      bodyVal = parsedB.value;
    }
    setBusy(true);
    try {
      const data = await api.request(selected.method, resolvedPath.trim(), {
        query: parsedQ.value,
        body: bodyVal,
      });
      setResponseOut(typeof data === 'string' ? data : JSON.stringify(data, null, 2));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">API explorer</h1>
          <p className="page-subtitle">
            All {ROUTE_CATALOG.length} Threat-Sentinel OpenAPI endpoints executed directly via the centralized JS API client.
          </p>
        </div>
      </div>

      <div className="filter-bar">
        <div className="field field-grow">
          <label className="field-label" htmlFor="exp-search">Search routes</label>
          <input id="exp-search" className="input mono" placeholder="/api/v1/clients…" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <div className="field" style={{ width: 220 }}>
          <label className="field-label" htmlFor="exp-tag">Resource tag</label>
          <select id="exp-tag" className="select" value={tagFilter} onChange={(e) => setTagFilter(e.target.value)}>
            <option value="">All tags ({ROUTE_CATALOG.length})</option>
            {tags.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
      </div>

      <div className="split-workspace">
        <aside className="list-rail" style={{ maxHeight: 620, overflowY: 'auto' }} aria-label="API routes">
          {filtered.map((route) => (
            <button
              key={`${route.method}-${route.path}`}
              type="button"
              className={`list-rail-item${selected.method === route.method && selected.path === route.path ? ' active' : ''}`}
              onClick={() => selectRoute(route)}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span className={`http-method ${route.method}`}>{route.method}</span>
                <span className="mono truncate" style={{ fontSize: 12 }}>{route.path.replace('/api/v1', '')}</span>
              </div>
              <div className="cell-sub truncate">{route.summary}</div>
            </button>
          ))}
        </aside>

        <div className="stack-md">
          <form className="panel stack-md" onSubmit={handleRun}>
            <div>
              <div className="meta-line" style={{ marginBottom: 4 }}>
                <span className={`http-method ${selected.method}`}>{selected.method}</span>
                <span className="meta-sep">·</span>
                <span>Tag: {selected.tag}</span>
                <span className="meta-sep">·</span>
                <span>Auth: {selected.auth}</span>
                <span className="meta-sep">·</span>
                <span>CSRF: {selected.csrf}</span>
              </div>
              <h2 className="panel-title">{selected.summary}</h2>
            </div>

            <div className="field">
              <label className="field-label" htmlFor="exp-path">Request path</label>
              <input id="exp-path" className="input mono" required value={resolvedPath} onChange={(e) => setResolvedPath(e.target.value)} />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="exp-query">Query parameters (JSON)</label>
              <textarea id="exp-query" className="textarea code" style={{ minHeight: 68 }} value={queryJson} onChange={(e) => setQueryJson(e.target.value)} />
            </div>

            {['POST', 'PATCH', 'PUT', 'DELETE'].includes(selected.method) && (
              <div className="field">
                <label className="field-label" htmlFor="exp-body">Request body (JSON)</label>
                <textarea id="exp-body" className="textarea code" style={{ minHeight: 110 }} value={bodyJson} onChange={(e) => setBodyJson(e.target.value)} />
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                <Send size={14} aria-hidden="true" />
                {busy ? 'Sending…' : 'Send request'}
              </button>
            </div>
          </form>

          <ErrorBanner error={error} />

          {responseOut && (
            <section className="panel stack-sm">
              <h3 className="panel-title">Response payload</h3>
              <pre className="json-viewer">{responseOut}</pre>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
