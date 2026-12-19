import React, { useEffect, useState, useCallback } from 'react';
import { Plus, RefreshCw, Upload, Send } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { formatUtc, truncateMiddle } from '../utils/formatters';
import { validateReason } from '../utils/validators';
import { EmptyState, ErrorBanner, InfoBanner, LoadingRows, Modal, StateText } from './UiPrimitives';

export function ManagedListsView({
  userRole,
  onNotify,
}: {
  userRole: 'admin' | 'operator';
  onNotify: (tone: 'ok' | 'error', title: string, description?: string) => void;
}) {
  const [lists, setLists] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [entries, setEntries] = useState<any[]>([]);
  const [matches, setMatches] = useState<any[]>([]);
  const [revisions, setRevisions] = useState<any[]>([]);
  const [tab, setTab] = useState<'entries' | 'matches' | 'revisions'>('entries');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<any>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newProv, setNewProv] = useState('SOC curated upload');
  const [newUrl, setNewUrl] = useState('');
  const [newReason, setNewReason] = useState('');

  const [stageOpen, setStageOpen] = useState(false);
  const [stageContent, setStageContent] = useState('');
  const [stageFormat, setStageFormat] = useState('auto');
  const [stageReason, setStageReason] = useState('');

  const [proposeOpen, setProposeOpen] = useState(false);
  const [proposeTtl, setProposeTtl] = useState('3600');
  const [proposeReason, setProposeReason] = useState('');

  const [busy, setBusy] = useState(false);

  const loadLists = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.lists.list({ limit: 100 });
      const rows = res.items || [];
      setLists(rows);
      if (rows.length && !selectedId) {
        setSelectedId(rows[0].id);
      }
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  const loadDetail = useCallback(async (id: string) => {
    try {
      const [d, e, m, r] = await Promise.all([
        api.lists.get(id),
        api.lists.entries(id, { limit: 100 }),
        api.lists.matches(id, { limit: 100 }),
        api.lists.revisions(id, { limit: 50 }),
      ]);
      setDetail(d);
      setEntries(e.items || []);
      setMatches(m.items || []);
      setRevisions(r.items || []);
    } catch (err) {
      setError(err);
    }
  }, []);

  useEffect(() => {
    loadLists();
  }, [loadLists]);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId);
  }, [selectedId, loadDetail]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    const rErr = validateReason(newReason);
    if (rErr) return onNotify('error', 'Validation error', rErr);
    setBusy(true);
    try {
      const created = await api.lists.create({
        name: newName.trim(),
        source_provenance: newProv.trim(),
        source_url: newUrl.trim() || null,
        reason: newReason.trim(),
      });
      onNotify('ok', 'List created', `Draft list "${created.name}" created.`);
      setCreateOpen(false);
      setNewName('');
      setNewUrl('');
      setNewReason('');
      await loadLists();
      setSelectedId(created.id);
    } catch (err: any) {
      onNotify('error', 'Create failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleStage(e: React.FormEvent) {
    e.preventDefault();
    if (!detail) return;
    const rErr = validateReason(stageReason);
    if (rErr) return onNotify('error', 'Validation error', rErr);
    setBusy(true);
    try {
      const res = await api.lists.stage(detail.id, {
        content: stageContent,
        format_hint: stageFormat,
        reason: stageReason.trim(),
      });
      onNotify('ok', 'Entries staged', `${res.valid_count ?? entries.length} valid entries staged as v${res.version}.`);
      setStageOpen(false);
      setStageContent('');
      setStageReason('');
      await loadDetail(detail.id);
      loadLists();
    } catch (err: any) {
      onNotify('error', 'Stage failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleTransition(action: 'activate' | 'retire') {
    if (!detail) return;
    setBusy(true);
    try {
      const payload = {
        expected_hash: detail.content_hash,
        reason: `${action === 'activate' ? 'Activate' : 'Retire'} ${detail.name} via console`,
      };
      if (action === 'activate') await api.lists.activate(detail.id, payload);
      else await api.lists.retire(detail.id, payload);
      onNotify('ok', `List ${action}d`, `${detail.name} updated.`);
      await loadDetail(detail.id);
      loadLists();
    } catch (err: any) {
      onNotify('error', `Could not ${action}`, err?.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleProposeActions(e: React.FormEvent) {
    e.preventDefault();
    if (!detail?.latest_revision_id) return;
    const rErr = validateReason(proposeReason);
    if (rErr) return onNotify('error', 'Validation error', rErr);
    setBusy(true);
    try {
      const res = await api.lists.proposeActions(detail.latest_revision_id, {
        list_revision_id: detail.latest_revision_id,
        ttl_seconds: Number(proposeTtl) || 3600,
        reason: proposeReason.trim(),
      });
      onNotify('ok', 'Proposals queued', `Queued ${res.proposed_count ?? 0} domain action proposals.`);
      setProposeOpen(false);
      setProposeReason('');
    } catch (err: any) {
      onNotify('error', 'Proposal failed', err?.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">Managed intelligence lists</h1>
          <p className="page-subtitle">
            Upload, stage, validate, activate, and propose response actions from versioned domain/IP lists.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-secondary" onClick={loadLists} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
          {userRole === 'admin' && (
            <button type="button" className="btn btn-primary" onClick={() => setCreateOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              New list
            </button>
          )}
        </div>
      </div>

      <InfoBanner>
        IP entries are stored for reference; scoring currently evaluates exact-domain signals only within the 250 same-family cap.
      </InfoBanner>

      <ErrorBanner error={error} onRetry={loadLists} />

      {loading ? (
        <div className="panel"><LoadingRows rows={5} /></div>
      ) : lists.length === 0 ? (
        <div className="panel">
          <EmptyState
            title="No managed lists yet"
            description="Create a draft list and stage TXT or CSV domain indicators."
            action={userRole === 'admin' ? <button type="button" className="btn btn-primary" onClick={() => setCreateOpen(true)}>Create first list</button> : undefined}
          />
        </div>
      ) : (
        <div className="split-workspace">
          <aside className="list-rail" aria-label="Managed lists">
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
                  <span>v{item.latest_version}</span>
                  <span className="meta-sep">·</span>
                  <span className="tabular">{item.entry_count ?? 0} entries</span>
                </div>
              </button>
            ))}
          </aside>

          {detail && (
            <section className="panel stack-md">
              <div className="page-header">
                <div>
                  <h2 className="panel-title" style={{ fontSize: 18 }}>{detail.name}</h2>
                  <div className="meta-line" style={{ marginTop: 4 }}>
                    <StateText value={detail.state} />
                    <span className="meta-sep">·</span>
                    <span>{detail.source_provenance}</span>
                    <span className="meta-sep">·</span>
                    <span className="mono">{truncateMiddle(detail.content_hash)}</span>
                  </div>
                </div>
                {userRole === 'admin' && (
                  <div className="page-actions">
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => setStageOpen(true)}>
                      <Upload size={13} aria-hidden="true" />
                      Stage entries
                    </button>
                    {detail.state !== 'active' && (
                      <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => handleTransition('activate')}>
                        Activate
                      </button>
                    )}
                    {detail.state === 'active' && (
                      <>
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setProposeOpen(true)}>
                          <Send size={13} aria-hidden="true" />
                          Propose actions
                        </button>
                        <button type="button" className="btn btn-danger btn-sm" disabled={busy} onClick={() => handleTransition('retire')}>
                          Retire
                        </button>
                      </>
                    )}
                  </div>
                )}
              </div>

              <div className="tab-bar" role="tablist">
                <button type="button" role="tab" aria-selected={tab === 'entries'} className={`tab-btn${tab === 'entries' ? ' active' : ''}`} onClick={() => setTab('entries')}>
                  Entries ({entries.length})
                </button>
                <button type="button" role="tab" aria-selected={tab === 'matches'} className={`tab-btn${tab === 'matches' ? ' active' : ''}`} onClick={() => setTab('matches')}>
                  Domain matches ({matches.length})
                </button>
                <button type="button" role="tab" aria-selected={tab === 'revisions'} className={`tab-btn${tab === 'revisions' ? ' active' : ''}`} onClick={() => setTab('revisions')}>
                  Revisions ({revisions.length})
                </button>
              </div>

              {tab === 'entries' && (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Kind</th>
                        <th>Value</th>
                        <th>Normalized</th>
                      </tr>
                    </thead>
                    <tbody>
                      {entries.map((entry, idx) => (
                        <tr key={entry.id || idx}>
                          <td className="mono">{entry.kind}</td>
                          <td className="cell-code cell-primary">{entry.value}</td>
                          <td className="cell-code text-secondary">{entry.normalized || entry.value}</td>
                        </tr>
                      ))}
                      {!entries.length && (
                        <tr><td colSpan={3} style={{ padding: 24, textAlign: 'center' }} className="text-muted">No entries staged yet.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              {tab === 'matches' && (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Domain</th>
                        <th className="num">Clients</th>
                        <th className="num">Hits</th>
                        <th>Last seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      {matches.map((m, idx) => (
                        <tr key={idx}>
                          <td className="cell-code cell-primary">{m.domain}</td>
                          <td className="num">{m.client_count}</td>
                          <td className="num">{m.hit_count}</td>
                          <td className="cell-code text-secondary">{formatUtc(m.last_seen)}</td>
                        </tr>
                      ))}
                      {!matches.length && (
                        <tr><td colSpan={4} style={{ padding: 24, textAlign: 'center' }} className="text-muted">No observed DNS matches recorded for this list.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              {tab === 'revisions' && (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Version</th>
                        <th>State</th>
                        <th>Content hash</th>
                        <th className="num">Entries</th>
                        <th>Reason</th>
                        <th>Created</th>
                      </tr>
                    </thead>
                    <tbody>
                      {revisions.map((r) => (
                        <tr key={r.revision_id || r.version}>
                          <td className="mono cell-primary">v{r.version}</td>
                          <td><StateText value={r.state} /></td>
                          <td className="cell-code text-secondary">{truncateMiddle(r.content_hash)}</td>
                          <td className="num">{r.entry_count ?? 0}</td>
                          <td>{r.reason}</td>
                          <td className="cell-code text-secondary">{formatUtc(r.created_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}
        </div>
      )}

      {createOpen && (
        <Modal
          title="Create managed list"
          onClose={() => setCreateOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>Cancel</button>
              <button type="submit" form="ml-create" className="btn btn-primary" disabled={busy}>Create draft</button>
            </>
          }
        >
          <form id="ml-create" className="stack-md" onSubmit={handleCreate}>
            <div className="field">
              <label className="field-label" htmlFor="ml-name">List name</label>
              <input id="ml-name" className="input mono" required placeholder="custom-blocklist" value={newName} onChange={(e) => setNewName(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ml-prov">Source provenance</label>
              <input id="ml-prov" className="input" required value={newProv} onChange={(e) => setNewProv(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ml-url">Source URL (optional)</label>
              <input id="ml-url" className="input mono" type="url" placeholder="https://example.org/list.txt" value={newUrl} onChange={(e) => setNewUrl(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ml-reason">Reason</label>
              <textarea id="ml-reason" className="textarea" required value={newReason} onChange={(e) => setNewReason(e.target.value)} placeholder="Describe why this list is being created…" />
            </div>
          </form>
        </Modal>
      )}

      {stageOpen && detail && (
        <Modal
          title={`Stage entries for ${detail.name}`}
          subtitle="Bounded TXT/CSV staging (2 MB / 50k rows / 5% invalid limit)."
          onClose={() => setStageOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setStageOpen(false)}>Cancel</button>
              <button type="submit" form="ml-stage" className="btn btn-primary" disabled={busy}>Stage snapshot</button>
            </>
          }
        >
          <form id="ml-stage" className="stack-md" onSubmit={handleStage}>
            <div className="field">
              <label className="field-label" htmlFor="ml-fmt">Format hint</label>
              <select id="ml-fmt" className="select" value={stageFormat} onChange={(e) => setStageFormat(e.target.value)}>
                <option value="auto">auto</option>
                <option value="txt">txt</option>
                <option value="csv">csv</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ml-content">Entries (one per line)</label>
              <textarea id="ml-content" className="textarea code" required rows={7} placeholder={'# comment\nbad-domain.test\n198.51.100.42'} value={stageContent} onChange={(e) => setStageContent(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ml-st-reason">Reason</label>
              <input id="ml-st-reason" className="input" required value={stageReason} onChange={(e) => setStageReason(e.target.value)} placeholder="Update from threat briefing" />
            </div>
          </form>
        </Modal>
      )}

      {proposeOpen && detail && (
        <Modal
          title="Propose response actions"
          subtitle={`Convert eligible domains in revision ${detail.latest_revision_id} into queued proposals.`}
          onClose={() => setProposeOpen(false)}
          footer={
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setProposeOpen(false)}>Cancel</button>
              <button type="submit" form="ml-propose" className="btn btn-primary" disabled={busy}>Queue proposals</button>
            </>
          }
        >
          <form id="ml-propose" className="stack-md" onSubmit={handleProposeActions}>
            <div className="field">
              <label className="field-label" htmlFor="ml-ttl">TTL seconds (60–86400)</label>
              <input id="ml-ttl" className="input tabular" type="number" min="60" max="86400" value={proposeTtl} onChange={(e) => setProposeTtl(e.target.value)} required />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ml-pr-reason">Reason</label>
              <textarea id="ml-pr-reason" className="textarea" required value={proposeReason} onChange={(e) => setProposeReason(e.target.value)} placeholder="Propose blocks for active high-trust list revision" />
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
