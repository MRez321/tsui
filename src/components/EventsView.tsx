import React, { useEffect, useState, useCallback } from 'react';
import { Download, Search, ChevronLeft, ChevronRight, ArrowUpDown } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatUtc, fromDatetimeLocal, triggerFileDownload } from '../utils/formatters';
import { validateTimeWindow } from '../utils/validators';
import { Drawer, EmptyState, ErrorBanner, LoadingRows, ScoreBar, StateText } from './UiPrimitives';

export function EventsView({
  initialDomainFilter = '',
  onNotify,
}: {
  initialDomainFilter?: string;
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [paginationMode, setPaginationMode] = useState<'page' | 'cursor'>('page');
  const [filters, setFilters] = useState({
    client: '',
    domain_prefix: initialDomainFilter,
    type: '',
    status: '',
    risk_min: '',
    from: '',
    to: '',
  });
  const [applied, setApplied] = useState(filters);
  const [sort, setSort] = useState('query_time');
  const [direction, setDirection] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [cursorHistory, setCursorHistory] = useState<Array<string | null>>([null]);
  const [cursorIdx, setCursorIdx] = useState(0);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasNext, setHasNext] = useState(false);
  const [hasPrevious, setHasPrevious] = useState(false);
  const [totalItems, setTotalItems] = useState<number | null>(null);
  const [items, setItems] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<any>(null);
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    if (initialDomainFilter) {
      setFilters((f) => ({ ...f, domain_prefix: initialDomainFilter }));
      setApplied((f) => ({ ...f, domain_prefix: initialDomainFilter }));
      setPage(1);
      setCursorHistory([null]);
      setCursorIdx(0);
    }
  }, [initialDomainFilter]);

  const buildFilterParams = useCallback(() => {
    return {
      client: applied.client || undefined,
      domain_prefix: applied.domain_prefix || undefined,
      type: applied.type || undefined,
      status: applied.status || undefined,
      risk_min: applied.risk_min !== '' ? Number(applied.risk_min) : undefined,
      from: fromDatetimeLocal(applied.from),
      to: fromDatetimeLocal(applied.to),
      sort,
      direction,
    };
  }, [applied, sort, direction]);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    const params = buildFilterParams();
    try {
      if (paginationMode === 'page') {
        const [pageRes, countRes] = await Promise.all([
          api.events.page({ ...params, page, page_size: pageSize }),
          api.events.count({
            client: params.client,
            domain_prefix: params.domain_prefix,
            type: params.type,
            status: params.status,
            risk_min: params.risk_min,
            from: params.from,
            to: params.to,
          }),
        ]);
        setItems(pageRes.items || []);
        setHasNext(Boolean(pageRes.has_next));
        setHasPrevious(Boolean(pageRes.has_previous));
        setTotalItems(countRes?.total_items ?? pageRes.total_items ?? null);
      } else {
        const activeCursor = cursorHistory[cursorIdx] || undefined;
        const res = await api.events.list({ ...params, cursor: activeCursor, limit: pageSize });
        setItems(res.items || []);
        setNextCursor(res.next_cursor || null);
      }
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [buildFilterParams, paginationMode, page, pageSize, cursorHistory, cursorIdx]);

  useEffect(() => {
    loadEvents();
  }, [loadEvents]);

  function applyFilters(e: React.FormEvent) {
    e.preventDefault();
    const fromIso = fromDatetimeLocal(filters.from);
    const toIso = fromDatetimeLocal(filters.to);
    const rangeErr = validateTimeWindow(fromIso, toIso, 30);
    if (rangeErr) {
      setValidationError(rangeErr);
      return;
    }
    setValidationError(null);
    setApplied(filters);
    setPage(1);
    setCursorHistory([null]);
    setCursorIdx(0);
  }

  function resetFilters() {
    const empty = { client: '', domain_prefix: '', type: '', status: '', risk_min: '', from: '', to: '' };
    setFilters(empty);
    setApplied(empty);
    setValidationError(null);
    setPage(1);
    setCursorHistory([null]);
    setCursorIdx(0);
  }

  function toggleSort(column: string) {
    if (sort === column) {
      setDirection((d) => (d === 'desc' ? 'asc' : 'desc'));
    } else {
      setSort(column);
      setDirection('desc');
    }
  }

  async function handleExport() {
    setExporting(true);
    try {
      const csv = await api.events.exportCsv(buildFilterParams());
      triggerFileDownload(csv, `threat-sentinel-events-${new Date().toISOString().slice(0, 10)}.csv`);
      onNotify('ok', 'CSV export ready', 'Downloaded formula-safe event observations.');
    } catch (err: any) {
      onNotify('error', 'Export failed', err?.message);
    } finally {
      setExporting(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">DNS events</h1>
          <p className="page-subtitle">
            Search collected observations with keyset or numbered pagination (max 30-day span).
          </p>
        </div>
        <div className="page-actions">
          <div className="segmented" role="tablist" aria-label="Pagination mode">
            <button
              type="button"
              role="tab"
              aria-selected={paginationMode === 'page'}
              className={`segmented-btn${paginationMode === 'page' ? ' active' : ''}`}
              onClick={() => setPaginationMode('page')}
            >
              Pages
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={paginationMode === 'cursor'}
              className={`segmented-btn${paginationMode === 'cursor' ? ' active' : ''}`}
              onClick={() => {
                setPaginationMode('cursor');
                setCursorHistory([null]);
                setCursorIdx(0);
              }}
            >
              Cursor
            </button>
          </div>
          <button type="button" className="btn btn-secondary" onClick={handleExport} disabled={exporting}>
            <Download size={14} aria-hidden="true" />
            {exporting ? 'Exporting…' : 'Export CSV'}
          </button>
        </div>
      </div>

      <form className="filter-bar" onSubmit={applyFilters}>
        <div className="field field-grow">
          <label className="field-label" htmlFor="evt-domain">Domain / prefix</label>
          <input
            id="evt-domain"
            className="input mono"
            placeholder="sync-cdn.test"
            value={filters.domain_prefix}
            onChange={(e) => setFilters((f) => ({ ...f, domain_prefix: e.target.value }))}
          />
        </div>
        <div className="field" style={{ width: 150 }}>
          <label className="field-label" htmlFor="evt-client">Client IP</label>
          <input
            id="evt-client"
            className="input mono"
            placeholder="10.42."
            value={filters.client}
            onChange={(e) => setFilters((f) => ({ ...f, client: e.target.value }))}
          />
        </div>
        <div className="field" style={{ width: 110 }}>
          <label className="field-label" htmlFor="evt-type">Type</label>
          <select
            id="evt-type"
            className="select"
            value={filters.type}
            onChange={(e) => setFilters((f) => ({ ...f, type: e.target.value }))}
          >
            <option value="">All</option>
            <option value="A">A</option>
            <option value="AAAA">AAAA</option>
            <option value="TXT">TXT</option>
            <option value="PTR">PTR</option>
          </select>
        </div>
        <div className="field" style={{ width: 130 }}>
          <label className="field-label" htmlFor="evt-status">Status</label>
          <select
            id="evt-status"
            className="select"
            value={filters.status}
            onChange={(e) => setFilters((f) => ({ ...f, status: e.target.value }))}
          >
            <option value="">All</option>
            <option value="NOERROR">NOERROR</option>
            <option value="NXDOMAIN">NXDOMAIN</option>
            <option value="SERVFAIL">SERVFAIL</option>
          </select>
        </div>
        <div className="field" style={{ width: 110 }}>
          <label className="field-label" htmlFor="evt-risk">Min risk</label>
          <input
            id="evt-risk"
            className="input tabular"
            type="number"
            min="0"
            max="1000"
            placeholder="0"
            value={filters.risk_min}
            onChange={(e) => setFilters((f) => ({ ...f, risk_min: e.target.value }))}
          />
        </div>
        <div className="field" style={{ width: 180 }}>
          <label className="field-label" htmlFor="evt-from">From (UTC)</label>
          <input
            id="evt-from"
            className="input"
            type="datetime-local"
            value={filters.from}
            onChange={(e) => setFilters((f) => ({ ...f, from: e.target.value }))}
          />
        </div>
        <div className="field" style={{ width: 180 }}>
          <label className="field-label" htmlFor="evt-to">To (UTC)</label>
          <input
            id="evt-to"
            className="input"
            type="datetime-local"
            value={filters.to}
            onChange={(e) => setFilters((f) => ({ ...f, to: e.target.value }))}
          />
        </div>
        <div className="row-actions" style={{ marginLeft: 'auto' }}>
          <button type="submit" className="btn btn-primary">
            <Search size={14} aria-hidden="true" />
            Apply
          </button>
          <button type="button" className="btn btn-secondary" onClick={resetFilters}>
            Reset
          </button>
        </div>
        {validationError && (
          <div className="field-error" style={{ width: '100%' }}>
            {validationError}
          </div>
        )}
      </form>

      <ErrorBanner error={error} onRetry={loadEvents} />

      <section className="panel-flush">
        {loading ? (
          <LoadingRows rows={8} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No matching events"
            description="Adjust your domain prefix, status, risk threshold, or time window filters."
            action={
              <button type="button" className="btn btn-secondary" onClick={resetFilters}>
                Clear filters
              </button>
            }
          />
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>
                      <button type="button" className="sort-btn" onClick={() => toggleSort('query_time')}>
                        Query time <ArrowUpDown size={12} aria-hidden="true" />
                      </button>
                    </th>
                    <th>
                      <button type="button" className="sort-btn" onClick={() => toggleSort('client_ip')}>
                        Client IP <ArrowUpDown size={12} aria-hidden="true" />
                      </button>
                    </th>
                    <th>
                      <button type="button" className="sort-btn" onClick={() => toggleSort('domain')}>
                        Domain <ArrowUpDown size={12} aria-hidden="true" />
                      </button>
                    </th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>Reply</th>
                    <th className="num">
                      <button type="button" className="sort-btn" onClick={() => toggleSort('risk_score')}>
                        Risk <ArrowUpDown size={12} aria-hidden="true" />
                      </button>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((evt) => (
                    <tr
                      key={evt.event_key}
                      className={`clickable${selectedEvent?.event_key === evt.event_key ? ' selected' : ''}`}
                      onClick={() => setSelectedEvent(evt)}
                    >
                      <td className="cell-code text-secondary">{formatUtc(evt.query_time)}</td>
                      <td className="cell-code">{evt.client_ip}</td>
                      <td className="cell-code cell-primary">{evt.domain}</td>
                      <td className="mono">{evt.type}</td>
                      <td><StateText value={evt.status} label={evt.status} /></td>
                      <td className="cell-code text-secondary truncate">{evt.reply}</td>
                      <td className="num"><ScoreBar score={evt.risk_score} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination-bar">
              <div className="meta-line">
                {paginationMode === 'page' ? (
                  <>
                    <span>Page <strong className="tabular">{page}</strong></span>
                    <span className="meta-sep">·</span>
                    <span className="tabular">{totalItems ?? items.length} total matching events</span>
                  </>
                ) : (
                  <>
                    <span>Cursor step <strong className="tabular">{cursorIdx + 1}</strong></span>
                    <span className="meta-sep">·</span>
                    <span className="tabular">{items.length} items shown</span>
                  </>
                )}
              </div>
              <div className="pagination-controls">
                <label htmlFor="evt-pagesize" className="sr-only">Rows per page</label>
                <select
                  id="evt-pagesize"
                  className="select"
                  style={{ width: 92, minHeight: 30, padding: '4px 8px' }}
                  value={pageSize}
                  onChange={(e) => {
                    setPageSize(Number(e.target.value));
                    setPage(1);
                    setCursorHistory([null]);
                    setCursorIdx(0);
                  }}
                >
                  <option value={25}>25 / pg</option>
                  <option value={50}>50 / pg</option>
                  <option value={100}>100 / pg</option>
                </select>
                {paginationMode === 'page' ? (
                  <>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={!hasPrevious}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      <ChevronLeft size={14} aria-hidden="true" />
                      Prev
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={!hasNext}
                      onClick={() => setPage((p) => p + 1)}
                    >
                      Next
                      <ChevronRight size={14} aria-hidden="true" />
                    </button>
                  </>
                ) : (
                  <>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={cursorIdx === 0}
                      onClick={() => setCursorIdx((i) => Math.max(0, i - 1))}
                    >
                      <ChevronLeft size={14} aria-hidden="true" />
                      Prev
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={!nextCursor}
                      onClick={() => {
                        if (!nextCursor) return;
                        setCursorHistory((prev) => [...prev.slice(0, cursorIdx + 1), nextCursor]);
                        setCursorIdx((i) => i + 1);
                      }}
                    >
                      Next
                      <ChevronRight size={14} aria-hidden="true" />
                    </button>
                  </>
                )}
              </div>
            </div>
          </>
        )}
      </section>

      {selectedEvent && (
        <Drawer
          title={selectedEvent.domain}
          subtitle={`event_key ${selectedEvent.event_key}`}
          onClose={() => setSelectedEvent(null)}
        >
          <div className="kv-grid">
            <div className="kv-item">
              <span className="kv-key">Query time</span>
              <span className="kv-val mono">{formatUtc(selectedEvent.query_time)}</span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Client IP</span>
              <span className="kv-val mono">{selectedEvent.client_ip}</span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Record type</span>
              <span className="kv-val mono">{selectedEvent.type}</span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Response status</span>
              <span className="kv-val"><StateText value={selectedEvent.status} label={selectedEvent.status} /></span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Reply payload</span>
              <span className="kv-val mono">{selectedEvent.reply}</span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Processing time</span>
              <span className="kv-val mono">{selectedEvent.processing_ms} ms</span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Risk score</span>
              <span className="kv-val mono">{selectedEvent.risk_score} / 1000</span>
            </div>
            <div className="kv-item">
              <span className="kv-key">Source ID</span>
              <span className="kv-val mono">{selectedEvent.source_id}</span>
            </div>
          </div>
          <div className="stack-sm">
            <span className="kv-key">Raw observation JSON</span>
            <pre className="json-viewer">{JSON.stringify(selectedEvent, null, 2)}</pre>
          </div>
        </Drawer>
      )}
    </div>
  );
}
