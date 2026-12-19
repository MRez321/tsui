/**
 * Deterministic in-memory Threat-Sentinel API adapter for Demo Sandbox mode.
 * Mirrors the exact response shapes, optimistic revision/hash checks, RBAC rules,
 * cursor pagination, offset pagination, and CSV export format described in
 * openapi_5829e247.json and api-reference_8110a2fa.md.
 */

const SOURCE_ID = '550e8400-e29b-41d4-a716-446655440001';
const SOURCE_ID_EDGE = '550e8400-e29b-41d4-a716-446655440002';

function makeHash(seed) {
  let h = 2166136261;
  const s = String(seed);
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const base = (h >>> 0).toString(16).padStart(8, '0');
  return (base + base.split('').reverse().join('')).repeat(4).slice(0, 64);
}

function makeUuid(prefix, idx) {
  const hex = idx.toString(16).padStart(12, '0');
  return `${prefix}-e29b-41d4-a716-${hex}`;
}

function csvCell(value) {
  const str = String(value ?? '');
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function createInitialState() {
  const now = new Date('2026-12-19T13:50:00Z').getTime();
  const isoAgo = (minutes) => new Date(now - minutes * 60000).toISOString().replace(/\.\d{3}Z$/, 'Z');

  const users = [
    {
      id: makeUuid('10000000', 1),
      username: 'admin',
      role: 'admin',
      active: true,
      created_at: isoAgo(18000),
      last_login_at: isoAgo(14),
    },
    {
      id: makeUuid('10000000', 2),
      username: 'operator',
      role: 'operator',
      active: true,
      created_at: isoAgo(14400),
      last_login_at: isoAgo(95),
    },
    {
      id: makeUuid('10000000', 3),
      username: 'soc-analyst-02',
      role: 'operator',
      active: true,
      created_at: isoAgo(8600),
      last_login_at: isoAgo(420),
    },
    {
      id: makeUuid('10000000', 4),
      username: 'legacy-ingest',
      role: 'operator',
      active: false,
      created_at: isoAgo(42000),
      last_login_at: isoAgo(9800),
    },
  ];

  const clients = [
    {
      id: makeUuid('20000000', 1),
      source_id: SOURCE_ID,
      ip: '10.42.8.19',
      hostname: 'fin-ws-019.corp.local',
      first_seen: isoAgo(21600),
      last_seen: isoAgo(2),
      score: 742,
      confidence: 0.91,
      alert_state: 'open',
      baseline_readiness: 'ready',
      collection_health: 'healthy',
      gap_count: 0,
    },
    {
      id: makeUuid('20000000', 2),
      source_id: SOURCE_ID,
      ip: '10.42.14.104',
      hostname: 'eng-mac-104.corp.local',
      first_seen: isoAgo(19200),
      last_seen: isoAgo(4),
      score: 468,
      confidence: 0.84,
      alert_state: 'open',
      baseline_readiness: 'ready',
      collection_health: 'healthy',
      gap_count: 0,
    },
    {
      id: makeUuid('20000000', 3),
      source_id: SOURCE_ID,
      ip: '10.42.3.55',
      hostname: 'jumpbox-eu-01.corp.local',
      first_seen: isoAgo(43200),
      last_seen: isoAgo(7),
      score: 385,
      confidence: 0.79,
      alert_state: 'open',
      baseline_readiness: 'ready',
      collection_health: 'healthy',
      gap_count: 1,
    },
    {
      id: makeUuid('20000000', 4),
      source_id: SOURCE_ID_EDGE,
      ip: '192.168.40.12',
      hostname: 'kiosk-lobby-12.branch.local',
      first_seen: isoAgo(6400),
      last_seen: isoAgo(18),
      score: 215,
      confidence: 0.62,
      alert_state: 'closed',
      baseline_readiness: 'insufficient',
      collection_health: 'stale',
      gap_count: 2,
    },
    {
      id: makeUuid('20000000', 5),
      source_id: SOURCE_ID,
      ip: '10.42.22.8',
      hostname: 'build-runner-08.ci.local',
      first_seen: isoAgo(28800),
      last_seen: isoAgo(3),
      score: 124,
      confidence: 0.71,
      alert_state: 'none',
      baseline_readiness: 'ready',
      collection_health: 'healthy',
      gap_count: 0,
    },
    {
      id: makeUuid('20000000', 6),
      source_id: SOURCE_ID,
      ip: '10.42.9.201',
      hostname: 'hr-laptop-201.corp.local',
      first_seen: isoAgo(11520),
      last_seen: isoAgo(11),
      score: 58,
      confidence: 0.55,
      alert_state: 'none',
      baseline_readiness: 'ready',
      collection_health: 'healthy',
      gap_count: 0,
    },
    {
      id: makeUuid('20000000', 7),
      source_id: SOURCE_ID_EDGE,
      ip: '192.168.40.88',
      hostname: 'cam-garage-88.iot.local',
      first_seen: isoAgo(52000),
      last_seen: isoAgo(35),
      score: 310,
      confidence: 0.73,
      alert_state: 'open',
      baseline_readiness: 'ready',
      collection_health: 'error',
      gap_count: 4,
    },
    {
      id: makeUuid('20000000', 8),
      source_id: SOURCE_ID,
      ip: '10.42.1.4',
      hostname: 'dns-probe-04.ops.local',
      first_seen: isoAgo(64000),
      last_seen: isoAgo(1),
      score: 18,
      confidence: 0.94,
      alert_state: 'none',
      baseline_readiness: 'ready',
      collection_health: 'healthy',
      gap_count: 0,
    },
  ];

  const domainSamples = [
    { name: 'x9k2m7q4.sync-cdn.test', registrable_domain: 'sync-cdn.test', suffix: 'test', is_reverse: false, risk: 740, type: 'TXT', status: 'NOERROR', reply: 'v=ts-chunk-0a91f4' },
    { name: 'beacon.telemetry-node.test', registrable_domain: 'telemetry-node.test', suffix: 'test', is_reverse: false, risk: 580, type: 'A', status: 'NOERROR', reply: '198.51.100.44' },
    { name: 'a7f8c2d9e1.dga-drop.test', registrable_domain: 'dga-drop.test', suffix: 'test', is_reverse: false, risk: 690, type: 'A', status: 'NXDOMAIN', reply: 'NXDOMAIN' },
    { name: 'c2-relay.darkedge.test', registrable_domain: 'darkedge.test', suffix: 'test', is_reverse: false, risk: 820, type: 'AAAA', status: 'NOERROR', reply: '2001:db8::91' },
    { name: 'updates.vendor-patch.test', registrable_domain: 'vendor-patch.test', suffix: 'test', is_reverse: false, risk: 110, type: 'A', status: 'NOERROR', reply: '203.0.113.19' },
    { name: 'api.github.com', registrable_domain: 'github.com', suffix: 'com', is_reverse: false, risk: 0, type: 'A', status: 'NOERROR', reply: '140.82.121.6' },
    { name: 'auth.corp.local', registrable_domain: 'corp.local', suffix: 'local', is_reverse: false, risk: 0, type: 'A', status: 'NOERROR', reply: '10.42.0.10' },
    { name: 'registry.npmjs.org', registrable_domain: 'npmjs.org', suffix: 'org', is_reverse: false, risk: 0, type: 'AAAA', status: 'NOERROR', reply: '2606:4700::6810:1223' },
    { name: '19.8.42.10.in-addr.arpa', registrable_domain: 'in-addr.arpa', suffix: 'arpa', is_reverse: true, risk: 15, type: 'PTR', status: 'NOERROR', reply: 'fin-ws-019.corp.local' },
    { name: 'exfil-02.cloudbridge.test', registrable_domain: 'cloudbridge.test', suffix: 'test', is_reverse: false, risk: 510, type: 'TXT', status: 'NOERROR', reply: 'base64:eyJzdGF0ZSI6MX0=' },
    { name: 'login-verify.payroll-sec.test', registrable_domain: 'payroll-sec.test', suffix: 'test', is_reverse: false, risk: 645, type: 'A', status: 'NOERROR', reply: '198.51.100.77' },
    { name: 'z4v9b1n8.nxburst.test', registrable_domain: 'nxburst.test', suffix: 'test', is_reverse: false, risk: 430, type: 'A', status: 'NXDOMAIN', reply: 'NXDOMAIN' },
  ];

  const domains = domainSamples.map((d, idx) => ({
    id: makeUuid('30000000', idx + 1),
    name: d.name,
    registrable_domain: d.registrable_domain,
    suffix: d.suffix,
    is_reverse: d.is_reverse,
    first_seen: isoAgo(14000 - idx * 420),
    last_seen: isoAgo(idx * 3 + 1),
  }));

  const events = Array.from({ length: 140 }, (_, i) => {
    const client = clients[i % clients.length];
    const dom = domainSamples[(i * 7 + (i % 3)) % domainSamples.length];
    const minutesAgo = Math.floor(i * 18 + (i % 5) * 2);
    const riskScore = i % 4 === 0 ? Math.min(980, dom.risk + (i % 50)) : Math.max(0, Math.round(dom.risk * 0.45));
    return {
      event_key: makeHash(`evt-${i}`).slice(0, 24),
      query_time: isoAgo(minutesAgo),
      source_id: client.source_id,
      client_id: client.id,
      client_ip: client.ip,
      domain: dom.name,
      type: dom.type,
      status: i % 11 === 0 ? 'NXDOMAIN' : dom.status,
      reply: i % 11 === 0 ? 'NXDOMAIN' : dom.reply,
      processing_ms: 2 + (i % 14),
      risk_score: riskScore,
    };
  });

  const alerts = [
    {
      id: makeUuid('40000000', 1),
      source_id: SOURCE_ID,
      client_id: clients[0].id,
      client_ip: clients[0].ip,
      rule_id: 'dns-tunnel-txt-entropy',
      rule_version: 2,
      severity: 'critical',
      status: 'open',
      created_at: isoAgo(12),
      score: 742,
      revision: 1,
      reason: null,
      feedback: [],
      summary: 'Sustained high-entropy TXT queries targeting *.sync-cdn.test (48 queries / 5m).',
    },
    {
      id: makeUuid('40000000', 2),
      source_id: SOURCE_ID,
      client_id: clients[0].id,
      client_ip: clients[0].ip,
      rule_id: 'ioc-exact-domain-c2',
      rule_version: 4,
      severity: 'high',
      status: 'open',
      created_at: isoAgo(29),
      score: 685,
      revision: 1,
      reason: null,
      feedback: [{ label: 'true_positive', reason: 'Matches curated threat-intel feed snapshot.', created_at: isoAgo(18), user: 'soc-analyst-02' }],
      summary: 'Exact domain IOC match for c2-relay.darkedge.test.',
    },
    {
      id: makeUuid('40000000', 3),
      source_id: SOURCE_ID,
      client_id: clients[1].id,
      client_ip: clients[1].ip,
      rule_id: 'dga-lexical-burst',
      rule_version: 3,
      severity: 'high',
      status: 'open',
      created_at: isoAgo(64),
      score: 468,
      revision: 2,
      reason: 'Assigned to triage queue',
      feedback: [],
      summary: 'Elevated NXDOMAIN lexical randomness against *.dga-drop.test.',
    },
    {
      id: makeUuid('40000000', 4),
      source_id: SOURCE_ID,
      client_id: clients[2].id,
      client_ip: clients[2].ip,
      rule_id: 'beacon-periodic-interval',
      rule_version: 1,
      severity: 'medium',
      status: 'open',
      created_at: isoAgo(142),
      score: 385,
      revision: 1,
      reason: null,
      feedback: [],
      summary: 'Periodic 60s DNS beacon cadence to beacon.telemetry-node.test.',
    },
    {
      id: makeUuid('40000000', 5),
      source_id: SOURCE_ID_EDGE,
      client_id: clients[6].id,
      client_ip: clients[6].ip,
      rule_id: 'nxdomain-spike-5m',
      rule_version: 1,
      severity: 'medium',
      status: 'open',
      created_at: isoAgo(210),
      score: 310,
      revision: 1,
      reason: null,
      feedback: [],
      summary: 'NXDOMAIN ratio crossed 0.65 baseline threshold.',
    },
    {
      id: makeUuid('40000000', 6),
      source_id: SOURCE_ID_EDGE,
      client_id: clients[3].id,
      client_ip: clients[3].ip,
      rule_id: 'nxdomain-spike-5m',
      rule_version: 1,
      severity: 'low',
      status: 'closed',
      created_at: isoAgo(980),
      score: 215,
      revision: 3,
      reason: 'Confirmed stale kiosk DNS cache during maintenance window.',
      feedback: [{ label: 'benign', reason: 'Maintenance DNS flush explained burst.', created_at: isoAgo(910), user: 'admin' }],
      summary: 'Transient NXDOMAIN burst following VLAN maintenance.',
    },
  ];

  const incidents = [
    {
      id: makeUuid('50000000', 1),
      title: 'Suspected DNS TXT tunneling from fin-ws-019',
      severity: 'critical',
      status: 'investigating',
      assigned_to: users[0].id,
      assigned_username: 'admin',
      revision: 2,
      created_at: isoAgo(26),
      updated_at: isoAgo(10),
      alert_ids: [alerts[0].id, alerts[1].id],
      observed_alerts: [
        { id: alerts[0].id, rule_id: alerts[0].rule_id, rule_version: 2, severity: 'critical', provenance: 'observed', summary: alerts[0].summary },
        { id: alerts[1].id, rule_id: alerts[1].rule_id, rule_version: 4, severity: 'high', provenance: 'observed', summary: alerts[1].summary },
      ],
      inferred_correlations: [
        { id: 'corr-01', rule_id: 'correlation-same-client-multi-family', rule_version: 1, provenance: 'inferred', summary: 'Both TXT entropy tunneling and exact C2 IOC occurred on 10.42.8.19 within 18 minutes.' },
      ],
      notes: [
        { id: 'note-01', author: 'admin', provenance: 'analyst', body: 'Isolated host telemetry for review; proposing exact-domain block on c2-relay.darkedge.test pending owner sign-off.', created_at: isoAgo(15) },
      ],
    },
    {
      id: makeUuid('50000000', 2),
      title: 'DGA NXDOMAIN wave on eng-mac-104',
      severity: 'high',
      status: 'open',
      assigned_to: users[1].id,
      assigned_username: 'operator',
      revision: 1,
      created_at: isoAgo(58),
      updated_at: isoAgo(58),
      alert_ids: [alerts[2].id],
      observed_alerts: [
        { id: alerts[2].id, rule_id: alerts[2].rule_id, rule_version: 3, severity: 'high', provenance: 'observed', summary: alerts[2].summary },
      ],
      inferred_correlations: [],
      notes: [
        { id: 'note-02', author: 'soc-analyst-02', provenance: 'analyst', body: 'Checking whether local test suite generated randomized .test domains.', created_at: isoAgo(44) },
      ],
    },
  ];

  const feeds = [
    {
      id: makeUuid('60000000', 1),
      name: 'abuse-ch-threatfox-domains',
      status: 'ok',
      snapshot_hash: makeHash('feed-1'),
      indicator_count: 14820,
      added_count: 42,
      removed_count: 11,
      error_category: null,
      ran_at: isoAgo(19),
    },
    {
      id: makeUuid('60000000', 2),
      name: 'internal-curated-c2',
      status: 'ok',
      snapshot_hash: makeHash('feed-2'),
      indicator_count: 318,
      added_count: 4,
      removed_count: 0,
      error_category: null,
      ran_at: isoAgo(34),
    },
    {
      id: makeUuid('60000000', 3),
      name: 'partner-phishing-mirror',
      status: 'warning',
      snapshot_hash: makeHash('feed-3'),
      indicator_count: 5412,
      added_count: 0,
      removed_count: 0,
      error_category: 'stale_upstream_etag',
      ran_at: isoAgo(240),
    },
  ];

  const threatIntel = [
    { id: makeUuid('61000000', 1), feed_id: feeds[0].id, kind: 'domain', value: 'c2-relay.darkedge.test', trust: 0.96, severity: 'critical', expires_at: '2027-06-30T00:00:00Z', revoked: false },
    { id: makeUuid('61000000', 2), feed_id: feeds[0].id, kind: 'domain', value: 'login-verify.payroll-sec.test', trust: 0.89, severity: 'high', expires_at: '2027-03-15T00:00:00Z', revoked: false },
    { id: makeUuid('61000000', 3), feed_id: feeds[1].id, kind: 'domain', value: 'sync-cdn.test', trust: 0.92, severity: 'high', expires_at: '2027-12-31T00:00:00Z', revoked: false },
    { id: makeUuid('61000000', 4), feed_id: feeds[1].id, kind: 'domain', value: 'dga-drop.test', trust: 0.84, severity: 'high', expires_at: '2027-09-01T00:00:00Z', revoked: false },
    { id: makeUuid('61000000', 5), feed_id: feeds[2].id, kind: 'domain', value: 'old-phish-example.test', trust: 0.61, severity: 'medium', expires_at: '2027-01-20T00:00:00Z', revoked: true },
    { id: makeUuid('61000000', 6), feed_id: feeds[0].id, kind: 'ip', value: '198.51.100.77', trust: 0.78, severity: 'medium', expires_at: '2027-05-01T00:00:00Z', revoked: false },
  ];

  const managedLists = [
    {
      id: makeUuid('70000000', 1),
      name: 'corporate-c2-blocklist',
      source_provenance: 'SECOPS curated feed',
      source_url: 'https://intel.corp.local/lists/c2.txt',
      state: 'active',
      active_version: 3,
      latest_version: 3,
      latest_revision_id: makeUuid('71000000', 3),
      content_hash: makeHash('list-1-v3'),
      entry_count: 4,
      match_count: 37,
      updated_at: isoAgo(180),
      scope_policy: { domain_only_scoring: true },
      severity_policy: { default: 'high' },
      trust_policy: { weight: 0.92 },
      revisions: [
        { revision_id: makeUuid('71000000', 3), version: 3, state: 'active', content_hash: makeHash('list-1-v3'), entry_count: 4, reason: 'Added sync-cdn.test and darkedge relay', created_at: isoAgo(180), created_by: 'admin' },
        { revision_id: makeUuid('71000000', 2), version: 2, state: 'retired', content_hash: makeHash('list-1-v2'), entry_count: 2, reason: 'Initial Q4 import', created_at: isoAgo(4800), created_by: 'admin' },
      ],
      entries: [
        { id: 'e-1', kind: 'domain', value: 'c2-relay.darkedge.test', normalized: 'c2-relay.darkedge.test' },
        { id: 'e-2', kind: 'domain', value: 'sync-cdn.test', normalized: 'sync-cdn.test' },
        { id: 'e-3', kind: 'domain', value: 'login-verify.payroll-sec.test', normalized: 'login-verify.payroll-sec.test' },
        { id: 'e-4', kind: 'ip', value: '198.51.100.77', normalized: '198.51.100.77' },
      ],
      matches: [
        { domain: 'c2-relay.darkedge.test', client_count: 1, hit_count: 19, last_seen: isoAgo(9) },
        { domain: 'sync-cdn.test', client_count: 1, hit_count: 18, last_seen: isoAgo(3) },
      ],
    },
    {
      id: makeUuid('70000000', 2),
      name: 'branch-phishing-watchlist',
      source_provenance: 'Manual SOC upload',
      source_url: null,
      state: 'draft',
      active_version: null,
      latest_version: 1,
      latest_revision_id: makeUuid('71000000', 11),
      content_hash: makeHash('list-2-v1'),
      entry_count: 2,
      match_count: 0,
      updated_at: isoAgo(52),
      scope_policy: { domain_only_scoring: true },
      severity_policy: { default: 'medium' },
      trust_policy: { weight: 0.75 },
      revisions: [
        { revision_id: makeUuid('71000000', 11), version: 1, state: 'staged', content_hash: makeHash('list-2-v1'), entry_count: 2, reason: 'Staged phishing domains from ticket INC-402', created_at: isoAgo(52), created_by: 'admin' },
      ],
      entries: [
        { id: 'e-10', kind: 'domain', value: 'payroll-sec.test', normalized: 'payroll-sec.test' },
        { id: 'e-11', kind: 'domain', value: 'dga-drop.test', normalized: 'dga-drop.test' },
      ],
      matches: [],
    },
  ];

  const dynamicLists = [
    {
      id: makeUuid('75000000', 1),
      name: 'high-risk-active-clients',
      kind: 'client_list',
      state: 'active',
      schedule_cron: '*/15 * * * *',
      evaluation_policy: { lookback_minutes: 60 },
      updated_at: isoAgo(15),
      conditions: [
        {
          id: 'cond-101',
          version: 1,
          state: 'active',
          composition: 'all',
          content_hash: makeHash('dlist-1-c1'),
          predicates: [
            { predicate: 'score_threshold', threshold: 300 },
            { predicate: 'alert_state', value: 'open' },
          ],
          reason: 'Track actively alerting high-risk clients for monitoring',
          created_at: isoAgo(3200),
        },
      ],
      membership: [
        { client_id: clients[0].id, ip: clients[0].ip, hostname: clients[0].hostname, score: clients[0].score, matched_at: isoAgo(12) },
        { client_id: clients[1].id, ip: clients[1].ip, hostname: clients[1].hostname, score: clients[1].score, matched_at: isoAgo(12) },
        { client_id: clients[2].id, ip: clients[2].ip, hostname: clients[2].hostname, score: clients[2].score, matched_at: isoAgo(15) },
      ],
      history: [
        { event: 'evaluated', added: 1, removed: 0, total: 3, evaluated_at: isoAgo(15), reason: 'Scheduled evaluation' },
        { event: 'evaluated', added: 2, removed: 0, total: 2, evaluated_at: isoAgo(135), reason: 'Initial activation run' },
      ],
    },
  ];

  const ruleSchemas = [
    { detector_kind: 'burst', family: 'volume', required_conditions: ['threshold_count', 'window_seconds'], description: 'Detects sudden query volume spikes per client.' },
    { detector_kind: 'nxdomain', family: 'resolution', required_conditions: ['ratio_threshold', 'min_queries'], description: 'Flags elevated NXDOMAIN response ratios.' },
    { detector_kind: 'dga_lexical', family: 'dga', required_conditions: ['entropy_threshold', 'min_label_length'], description: 'Scores high-entropy pseudorandom domain labels.' },
    { detector_kind: 'tunnelling', family: 'exfiltration', required_conditions: ['txt_bytes_threshold', 'unique_subdomains'], description: 'Identifies high-volume TXT/long-subdomain tunneling.' },
    { detector_kind: 'beaconing', family: 'c2', required_conditions: ['interval_seconds', 'jitter_tolerance'], description: 'Detects periodic heartbeat DNS polling.' },
    { detector_kind: 'exact_domain_ioc', family: 'threat_intel', required_conditions: ['min_trust'], description: 'Matches active threat-intel exact domains.' },
    { detector_kind: 'safe_domain_pattern', family: 'pattern', required_conditions: ['suffix_allowlist'], description: 'Bounded non-regex domain pattern detector.' },
  ];

  const rules = [
    {
      rule_id: 'dns-tunnel-txt-entropy',
      detector_kind: 'tunnelling',
      family: 'exfiltration',
      version: 2,
      revision: 2,
      state: 'active',
      severity: 'critical',
      window_size: '5m',
      cooldown_seconds: 600,
      content_hash: makeHash('rule-1-v2'),
      conditions: { txt_bytes_threshold: 180, unique_subdomains: 12 },
      reason: 'Tightened subdomain threshold after Q4 red-team test',
      updated_at: isoAgo(1440),
    },
    {
      rule_id: 'ioc-exact-domain-c2',
      detector_kind: 'exact_domain_ioc',
      family: 'threat_intel',
      version: 4,
      revision: 4,
      state: 'active',
      severity: 'high',
      window_size: '1m',
      cooldown_seconds: 300,
      content_hash: makeHash('rule-2-v4'),
      conditions: { min_trust: 0.8 },
      reason: 'Production IOC matching threshold',
      updated_at: isoAgo(2880),
    },
    {
      rule_id: 'dga-lexical-burst',
      detector_kind: 'dga_lexical',
      family: 'dga',
      version: 3,
      revision: 3,
      state: 'active',
      severity: 'high',
      window_size: '10m',
      cooldown_seconds: 900,
      content_hash: makeHash('rule-3-v3'),
      conditions: { entropy_threshold: 3.6, min_label_length: 10 },
      reason: 'Reduced false positives on CDN hashes',
      updated_at: isoAgo(4300),
    },
    {
      rule_id: 'beacon-periodic-interval',
      detector_kind: 'beaconing',
      family: 'c2',
      version: 1,
      revision: 1,
      state: 'active',
      severity: 'medium',
      window_size: '30m',
      cooldown_seconds: 1800,
      content_hash: makeHash('rule-4-v1'),
      conditions: { interval_seconds: 60, jitter_tolerance: 0.12 },
      reason: 'Initial C2 beacon cadence detector',
      updated_at: isoAgo(7200),
    },
    {
      rule_id: 'nxdomain-spike-5m',
      detector_kind: 'nxdomain',
      family: 'resolution',
      version: 1,
      revision: 1,
      state: 'draft',
      severity: 'medium',
      window_size: '5m',
      cooldown_seconds: 600,
      content_hash: makeHash('rule-5-v1'),
      conditions: { ratio_threshold: 0.65, min_queries: 20 },
      reason: 'Draft tuning for branch kiosk noise',
      updated_at: isoAgo(180),
    },
  ];

  const scoringRevisions = [
    {
      id: makeUuid('80000000', 1),
      revision_number: 3,
      state: 'active',
      content_hash: makeHash('score-rev-3'),
      reason: 'Balanced exfiltration and threat_intel weights summing to 1000',
      created_at: isoAgo(3600),
      created_by: 'admin',
      payload: {
        weights: {
          threat_intel: 250,
          exfiltration: 220,
          c2: 200,
          dga: 150,
          resolution: 100,
          volume: 80,
        },
        decay_half_life_minutes: 60,
        same_family_mode: 'decayed_max',
      },
    },
    {
      id: makeUuid('80000000', 2),
      revision_number: 4,
      state: 'draft',
      content_hash: makeHash('score-rev-4'),
      reason: 'Draft proposal raising DGA weight to 180',
      created_at: isoAgo(120),
      created_by: 'admin',
      payload: {
        weights: {
          threat_intel: 250,
          exfiltration: 200,
          c2: 200,
          dga: 180,
          resolution: 90,
          volume: 80,
        },
        decay_half_life_minutes: 45,
        same_family_mode: 'decayed_max',
      },
    },
  ];

  const settings = {
    settings: {
      'baseline.days': 7,
      'baseline.minimum_complete_days': 3,
      'baseline.minimum_events': 100,
    },
    revision: 3,
    active: true,
    updated_at: isoAgo(2880),
  };

  const whitelist = [
    {
      id: makeUuid('90000000', 1),
      kind: 'domain',
      scope: 'exact',
      value: 'auth.corp.local',
      purpose: 'known-benign',
      source_id: SOURCE_ID,
      expires_at: '2027-12-31T00:00:00Z',
      revision: 1,
      status: 'active',
      reason: 'Core corporate identity provider domain',
      created_at: isoAgo(12000),
    },
    {
      id: makeUuid('90000000', 2),
      kind: 'domain',
      scope: 'exact',
      value: 'registry.npmjs.org',
      purpose: 'ci-allowlist',
      source_id: SOURCE_ID,
      expires_at: '2027-06-30T00:00:00Z',
      revision: 1,
      status: 'active',
      reason: 'Approved build-runner package registry',
      created_at: isoAgo(9500),
    },
    {
      id: makeUuid('90000000', 3),
      kind: 'domain',
      scope: 'exact',
      value: 'updates.vendor-patch.test',
      purpose: 'maintenance',
      source_id: null,
      expires_at: '2026-12-25T00:00:00Z',
      revision: 1,
      status: 'active',
      reason: 'Temporary exception during patch rollout',
      created_at: isoAgo(600),
    },
  ];

  const actions = [
    {
      id: makeUuid('a0000000', 1),
      source_id: SOURCE_ID,
      kind: 'domain',
      target: 'c2-relay.darkedge.test',
      state: 'queued',
      ttl_seconds: 3600,
      evidence_refs: [alerts[1].id],
      reason: 'Confirmed IOC from ThreatFox and corporate-c2-blocklist',
      revision: 1,
      created_at: isoAgo(9),
      updated_at: isoAgo(9),
    },
    {
      id: makeUuid('a0000000', 2),
      source_id: SOURCE_ID,
      kind: 'domain',
      target: 'login-verify.payroll-sec.test',
      state: 'approved',
      ttl_seconds: 7200,
      evidence_refs: [threatIntel[1].id],
      reason: 'Approved block pending engine execution lease',
      revision: 2,
      created_at: isoAgo(110),
      updated_at: isoAgo(88),
    },
    {
      id: makeUuid('a0000000', 3),
      source_id: SOURCE_ID,
      kind: 'domain',
      target: 'old-phish-example.test',
      state: 'rejected',
      ttl_seconds: 1800,
      evidence_refs: [threatIntel[4].id],
      reason: 'Indicator revoked by upstream feed',
      revision: 2,
      created_at: isoAgo(2400),
      updated_at: isoAgo(2310),
    },
  ];

  return {
    now,
    isoAgo,
    currentUser: null,
    users,
    clients,
    domains,
    events,
    alerts,
    incidents,
    feeds,
    threatIntel,
    managedLists,
    dynamicLists,
    ruleSchemas,
    rules,
    scoringRevisions,
    settings,
    whitelist,
    actions,
    idCounter: 200,
  };
}

function paginate(items, cursor, limit = 50) {
  const safeLimit = Math.max(1, Math.min(200, Number(limit) || 50));
  const offset = cursor ? Math.max(0, parseInt(cursor, 10) || 0) : 0;
  const slice = items.slice(offset, offset + safeLimit);
  const nextOffset = offset + safeLimit;
  return {
    items: slice,
    next_cursor: nextOffset < items.length ? String(nextOffset) : null,
  };
}

function ok(data, status = 200) {
  return { status, data };
}

function fail(status, code, message) {
  return {
    status,
    data: {
      error: {
        code,
        message,
        request_id: `req-demo-${Math.random().toString(36).slice(2, 10)}`,
      },
    },
  };
}

export function createDemoTransport() {
  const db = createInitialState();

  function requireAdmin() {
    if (!db.currentUser) return fail(401, 'request_denied', 'Authentication required.');
    if (db.currentUser.role !== 'admin') {
      return fail(403, 'request_denied', 'Admin role is required for this operation.');
    }
    return null;
  }

  function filterEvents(query) {
    let rows = [...db.events];
    if (query.source_id) rows = rows.filter((e) => e.source_id === query.source_id);
    if (query.client) rows = rows.filter((e) => e.client_ip.includes(String(query.client).trim()));
    if (query.domain) rows = rows.filter((e) => e.domain === String(query.domain).trim());
    if (query.domain_prefix) {
      const p = String(query.domain_prefix).trim().toLowerCase();
      rows = rows.filter((e) => e.domain.toLowerCase().startsWith(p) || e.domain.toLowerCase().includes(p));
    }
    if (query.type) rows = rows.filter((e) => e.type.toUpperCase() === String(query.type).toUpperCase());
    if (query.status) rows = rows.filter((e) => e.status.toUpperCase() === String(query.status).toUpperCase());
    if (query.reply) rows = rows.filter((e) => e.reply.toLowerCase().includes(String(query.reply).toLowerCase()));
    if (query.risk_min !== undefined && query.risk_min !== '') {
      const min = Number(query.risk_min);
      rows = rows.filter((e) => e.risk_score >= min);
    }
    if (query.from) {
      const fromMs = new Date(query.from).getTime();
      if (!Number.isNaN(fromMs)) rows = rows.filter((e) => new Date(e.query_time).getTime() >= fromMs);
    }
    if (query.to) {
      const toMs = new Date(query.to).getTime();
      if (!Number.isNaN(toMs)) rows = rows.filter((e) => new Date(e.query_time).getTime() <= toMs);
    }
    const sortKey = query.sort || 'query_time';
    const dir = query.direction === 'asc' ? 1 : -1;
    rows.sort((a, b) => {
      const av = a[sortKey];
      const bv = b[sortKey];
      if (av === bv) return 0;
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
      return String(av).localeCompare(String(bv)) * dir;
    });
    return rows;
  }

  return async function demoTransport({ method, path, query = {}, body = {} }) {
    // Tiny realistic latency so loading skeletons are visible without lagging
    await new Promise((r) => setTimeout(r, 90));

    // Health probes (unauthenticated)
    if (method === 'GET' && path === '/health/live') return ok({ live: true });
    if (method === 'GET' && path === '/health/ready') return ok({ ready: true });

    // Auth
    if (method === 'POST' && path === '/api/v1/auth/login') {
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      if (!username || !password) return fail(422, 'validation_failed', 'Username and password are required.');
      const found = db.users.find((u) => u.username === username && u.active);
      if (!found) {
        return fail(401, 'request_denied', 'Invalid credentials. In demo mode, use "admin" or "operator" with any password.');
      }
      db.currentUser = found;
      return ok({
        user_id: found.id,
        username: found.username,
        role: found.role,
        active: found.active,
        csrf_token: `demo-csrf-${found.role}-9f8a7b`,
      });
    }

    if (method === 'POST' && path === '/api/v1/auth/logout') {
      db.currentUser = null;
      return ok(null, 204);
    }

    if (method === 'GET' && path === '/api/v1/auth/session') {
      if (!db.currentUser) return fail(401, 'request_denied', 'No active session.');
      return ok({
        user_id: db.currentUser.id,
        username: db.currentUser.username,
        role: db.currentUser.role,
        active: db.currentUser.active,
      });
    }

    if (!db.currentUser) {
      return fail(401, 'request_denied', 'Authentication required.');
    }

    // System Health
    if (method === 'GET' && path === '/api/v1/system/health') {
      const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      return ok({
        status: 'ok',
        engine_seen_at: nowIso,
        component_status: { database: 'ok' },
        jobs: [
          { source_id: SOURCE_ID, job_name: 'collect', status: 'ok', seen_at: db.isoAgo(1), last_success_at: db.isoAgo(1), complete_through: db.isoAgo(2), error_code: null },
          { source_id: SOURCE_ID, job_name: 'analysis', status: 'ok', seen_at: db.isoAgo(2), last_success_at: db.isoAgo(2), complete_through: db.isoAgo(4), error_code: null },
          { source_id: SOURCE_ID_EDGE, job_name: 'collect', status: 'warning', seen_at: db.isoAgo(14), last_success_at: db.isoAgo(21), complete_through: db.isoAgo(25), error_code: 'source_lag' },
        ],
        source_freshness: [
          { source_id: SOURCE_ID, name: 'threatdns-core', complete_through: db.isoAgo(2), committed_at: db.isoAgo(1) },
          { source_id: SOURCE_ID_EDGE, name: 'threatdns-branch', complete_through: db.isoAgo(25), committed_at: db.isoAgo(21) },
        ],
        known_gaps: 3,
        active_config_revision: db.settings.revision,
        analysis: [
          {
            source_id: SOURCE_ID,
            seen_at: db.isoAgo(2),
            last_success_at: db.isoAgo(2),
            watermark: db.isoAgo(4),
            status: 'ok',
            error_code: null,
            per_stage: [
              { name: 'discovery', watermark: db.isoAgo(2), last_failure: null, backlog: 0, error_code: null, freshness_seconds: 120 },
              { name: 'metrics', watermark: db.isoAgo(3), last_failure: null, backlog: 0, error_code: null, freshness_seconds: 180 },
              { name: 'signals', watermark: db.isoAgo(3), last_failure: null, backlog: 2, error_code: null, freshness_seconds: 180 },
              { name: 'alerts', watermark: db.isoAgo(4), last_failure: null, backlog: 0, error_code: null, freshness_seconds: 240 },
              { name: 'scores', watermark: db.isoAgo(4), last_failure: null, backlog: 0, error_code: null, freshness_seconds: 240 },
              { name: 'correlation', watermark: db.isoAgo(5), last_failure: null, backlog: 1, error_code: null, freshness_seconds: 300 },
              { name: 'checkpoint', watermark: db.isoAgo(5), last_failure: null, backlog: 0, error_code: null, freshness_seconds: 300 },
            ],
          },
        ],
      });
    }

    // Events
    if (method === 'GET' && path === '/api/v1/events') {
      return ok(paginate(filterEvents(query), query.cursor, query.limit));
    }
    if (method === 'GET' && path === '/api/v1/events/count') {
      return ok({ total_items: filterEvents(query).length });
    }
    if (method === 'GET' && path === '/api/v1/events/page') {
      const rows = filterEvents(query);
      const pageSize = Math.max(1, Math.min(200, Number(query.page_size) || 50));
      const page = Math.max(1, Number(query.page) || 1);
      const totalItems = rows.length;
      const start = (page - 1) * pageSize;
      return ok({
        items: rows.slice(start, start + pageSize),
        page,
        page_size: pageSize,
        total_items: totalItems,
        has_previous: page > 1,
        has_next: start + pageSize < totalItems,
      });
    }
    if (method === 'GET' && path === '/api/v1/events/export') {
      const rows = filterEvents(query);
      const header = 'event_key,query_time,source_id,client_ip,domain,type,status,reply,processing_ms,risk_score';
      const lines = rows.map((r) =>
        [r.event_key, r.query_time, r.source_id, r.client_ip, r.domain, r.type, r.status, r.reply, r.processing_ms, r.risk_score]
          .map(csvCell)
          .join(',')
      );
      return ok([header, ...lines].join('\n'));
    }

    // Clients
    if (method === 'GET' && path === '/api/v1/clients') {
      let rows = [...db.clients];
      if (query.source_id) rows = rows.filter((c) => c.source_id === query.source_id);
      if (query.ip) rows = rows.filter((c) => c.ip.includes(String(query.ip).trim()));
      if (query.hostname) {
        const q = String(query.hostname).toLowerCase();
        rows = rows.filter((c) => (c.hostname || '').toLowerCase().includes(q) || c.ip.includes(q));
      }
      if (query.alert_state) rows = rows.filter((c) => c.alert_state === query.alert_state);
      if (query.baseline_readiness) rows = rows.filter((c) => c.baseline_readiness === query.baseline_readiness);
      if (query.collection_health) rows = rows.filter((c) => c.collection_health === query.collection_health);
      if (query.score_min !== undefined && query.score_min !== '') rows = rows.filter((c) => c.score >= Number(query.score_min));
      if (query.score_max !== undefined && query.score_max !== '') rows = rows.filter((c) => c.score <= Number(query.score_max));
      return ok(paginate(rows, query.cursor, query.limit));
    }

    let match;
    if ((match = path.match(/^\/api\/v1\/clients\/([^/]+)$/))) {
      const client = db.clients.find((c) => c.id === match[1]);
      if (!client) return fail(404, 'not_found', 'Client not found.');
      return ok(client);
    }
    if ((match = path.match(/^\/api\/v1\/clients\/([^/]+)\/summary$/))) {
      const client = db.clients.find((c) => c.id === match[1]);
      if (!client) return fail(404, 'not_found', 'Client not found.');
      return ok({
        client_id: client.id,
        score: client.score,
        confidence: client.confidence,
        baseline_readiness: client.baseline_readiness,
        collection_health: client.collection_health,
        gap_count: client.gap_count,
        time_range: { from: client.first_seen, until: client.last_seen },
      });
    }
    if ((match = path.match(/^\/api\/v1\/clients\/([^/]+)\/events$/))) {
      const rows = db.events.filter((e) => e.client_id === match[1]);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if ((match = path.match(/^\/api\/v1\/clients\/([^/]+)\/risk$/))) {
      const client = db.clients.find((c) => c.id === match[1]);
      if (!client) return fail(404, 'not_found', 'Client not found.');
      const points = Array.from({ length: 12 }, (_, idx) => {
        const factor = 0.45 + Math.sin(idx * 0.7) * 0.2 + (idx / 11) * 0.45;
        return {
          timestamp: db.isoAgo((11 - idx) * 60),
          score: Math.min(1000, Math.max(0, Math.round(client.score * factor))),
          confidence: Number(Math.min(0.99, Math.max(0.4, client.confidence - 0.1 + idx * 0.01)).toFixed(2)),
        };
      });
      return ok({ items: points, next_cursor: null });
    }
    if ((match = path.match(/^\/api\/v1\/clients\/([^/]+)\/metrics$/))) {
      const client = db.clients.find((c) => c.id === match[1]);
      if (!client) return fail(404, 'not_found', 'Client not found.');
      return ok({
        items: [
          { window: query.window || '1h', total_queries: 1840 + Math.round(client.score * 2.1), unique_domains: 142, nxdomain_ratio: client.score > 300 ? 0.34 : 0.04, txt_queries: client.score > 500 ? 48 : 3, baseline_deviation: Number((client.score / 180).toFixed(2)) },
          { window: query.window || '24h', total_queries: 28410, unique_domains: 816, nxdomain_ratio: client.score > 300 ? 0.21 : 0.03, txt_queries: client.score > 500 ? 312 : 24, baseline_deviation: Number((client.score / 220).toFixed(2)) },
        ],
        next_cursor: null,
      });
    }
    if ((match = path.match(/^\/api\/v1\/clients\/([^/]+)\/alerts$/))) {
      const rows = db.alerts.filter((a) => a.client_id === match[1] && (!query.status || a.status === query.status));
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if ((match = path.match(/^\/api\/v1\/clients\/([^/]+)\/domains$/))) {
      const rows = db.events.filter((e) => e.client_id === match[1]);
      const counts = new Map();
      rows.forEach((r) => {
        const prev = counts.get(r.domain) || { domain: r.domain, query_count: 0, nxdomain_count: 0, max_risk: 0, last_type: r.type };
        prev.query_count += 1;
        if (r.status === 'NXDOMAIN') prev.nxdomain_count += 1;
        prev.max_risk = Math.max(prev.max_risk, r.risk_score);
        counts.set(r.domain, prev);
      });
      return ok(paginate([...counts.values()].sort((a, b) => b.query_count - a.query_count), query.cursor, query.limit));
    }
    if ((match = path.match(/^\/api\/v1\/clients\/([^/]+)\/timeline$/))) {
      const clientAlerts = db.alerts
        .filter((a) => a.client_id === match[1])
        .map((a) => ({ kind: 'alert', timestamp: a.created_at, provenance: 'inferred', title: `${a.rule_id} (v${a.rule_version})`, detail: a.summary, severity: a.severity }));
      const clientEvents = db.events
        .filter((e) => e.client_id === match[1])
        .slice(0, 12)
        .map((e) => ({ kind: 'event', timestamp: e.query_time, provenance: 'observed', title: `${e.type} ${e.domain}`, detail: `Status ${e.status} · Reply ${e.reply} · Risk ${e.risk_score}`, severity: e.risk_score >= 400 ? 'high' : 'low' }));
      const combined = [...clientAlerts, ...clientEvents].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
      return ok(paginate(combined, query.cursor, query.limit));
    }

    // Alerts
    if (method === 'GET' && path === '/api/v1/alerts') {
      let rows = [...db.alerts];
      if (query.source_id) rows = rows.filter((a) => a.source_id === query.source_id);
      if (query.status) rows = rows.filter((a) => a.status === query.status);
      if (query.severity) rows = rows.filter((a) => a.severity === query.severity);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'PATCH' && (match = path.match(/^\/api\/v1\/alerts\/([^/]+)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const alert = db.alerts.find((a) => a.id === match[1]);
      if (!alert) return fail(404, 'not_found', 'Alert not found.');
      if (Number(body.revision) !== alert.revision) {
        return fail(409, 'revision_conflict', `Expected revision ${alert.revision}, received ${body.revision}.`);
      }
      if (body.status) alert.status = body.status;
      if (body.reason !== undefined) alert.reason = body.reason;
      alert.revision += 1;
      return ok(alert);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/alerts\/([^/]+)\/feedback$/))) {
      const alert = db.alerts.find((a) => a.id === match[1]);
      if (!alert) return fail(404, 'not_found', 'Alert not found.');
      const entry = {
        label: body.label,
        reason: body.reason,
        created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        user: db.currentUser.username,
      };
      alert.feedback.push(entry);
      return ok(entry, 201);
    }

    // Incidents
    if (method === 'GET' && path === '/api/v1/incidents') {
      let rows = [...db.incidents];
      if (query.status) rows = rows.filter((inc) => inc.status === query.status);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'POST' && path === '/api/v1/incidents') {
      const denied = requireAdmin();
      if (denied) return denied;
      db.idCounter += 1;
      const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      const alertIds = Array.isArray(body.alert_ids) ? body.alert_ids : [];
      const linked = db.alerts.filter((a) => alertIds.includes(a.id));
      const inc = {
        id: makeUuid('50000000', db.idCounter),
        title: body.title,
        severity: body.severity,
        status: 'open',
        assigned_to: db.currentUser.id,
        assigned_username: db.currentUser.username,
        revision: 1,
        created_at: nowIso,
        updated_at: nowIso,
        alert_ids: alertIds,
        observed_alerts: linked.map((a) => ({ id: a.id, rule_id: a.rule_id, rule_version: a.rule_version, severity: a.severity, provenance: 'observed', summary: a.summary })),
        inferred_correlations: [],
        notes: [],
      };
      db.incidents.unshift(inc);
      return ok(inc, 201);
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/incidents\/([^/]+)$/))) {
      const inc = db.incidents.find((i) => i.id === match[1]);
      if (!inc) return fail(404, 'not_found', 'Incident not found.');
      return ok(inc);
    }
    if (method === 'PATCH' && (match = path.match(/^\/api\/v1\/incidents\/([^/]+)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const inc = db.incidents.find((i) => i.id === match[1]);
      if (!inc) return fail(404, 'not_found', 'Incident not found.');
      if (Number(body.revision) !== inc.revision) {
        return fail(409, 'revision_conflict', `Expected revision ${inc.revision}.`);
      }
      if (body.status) inc.status = body.status;
      if (body.assigned_to !== undefined) {
        inc.assigned_to = body.assigned_to;
        const u = db.users.find((x) => x.id === body.assigned_to);
        inc.assigned_username = u ? u.username : null;
      }
      inc.revision += 1;
      inc.updated_at = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      return ok(inc);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/incidents\/([^/]+)\/notes$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const inc = db.incidents.find((i) => i.id === match[1]);
      if (!inc) return fail(404, 'not_found', 'Incident not found.');
      const note = {
        id: `note-${Date.now()}`,
        author: db.currentUser.username,
        provenance: 'analyst',
        body: body.body,
        created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      };
      inc.notes.push(note);
      inc.updated_at = note.created_at;
      return ok(note, 201);
    }

    // Domains & Threat Intel
    if (method === 'GET' && path === '/api/v1/domains') {
      let rows = [...db.domains];
      if (query.name) {
        const q = String(query.name).toLowerCase();
        rows = rows.filter((d) => d.name.toLowerCase().includes(q) || d.registrable_domain.toLowerCase().includes(q));
      }
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'GET' && path === '/api/v1/feeds') {
      return ok({ items: db.feeds });
    }
    if (method === 'GET' && path === '/api/v1/threat-intel') {
      let rows = [...db.threatIntel];
      if (query.feed_id) rows = rows.filter((t) => t.feed_id === query.feed_id);
      if (query.kind) rows = rows.filter((t) => t.kind === query.kind);
      if (query.value) rows = rows.filter((t) => t.value.toLowerCase().includes(String(query.value).toLowerCase()));
      return ok(paginate(rows, query.cursor, query.limit));
    }

    // Managed Lists
    if (method === 'GET' && path === '/api/v1/lists') {
      let rows = [...db.managedLists];
      if (query.name) rows = rows.filter((l) => l.name.toLowerCase().includes(String(query.name).toLowerCase()));
      if (query.state) rows = rows.filter((l) => l.state === query.state);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'POST' && path === '/api/v1/lists') {
      const denied = requireAdmin();
      if (denied) return denied;
      db.idCounter += 1;
      const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      const list = {
        id: makeUuid('70000000', db.idCounter),
        name: body.name,
        source_provenance: body.source_provenance,
        source_url: body.source_url || null,
        state: 'draft',
        active_version: null,
        latest_version: 1,
        latest_revision_id: makeUuid('71000000', db.idCounter),
        content_hash: makeHash(`list-${db.idCounter}`),
        entry_count: 0,
        match_count: 0,
        updated_at: nowIso,
        scope_policy: body.scope_policy || { domain_only_scoring: true },
        severity_policy: body.severity_policy || { default: 'medium' },
        trust_policy: body.trust_policy || { weight: 0.7 },
        revisions: [{ revision_id: makeUuid('71000000', db.idCounter), version: 1, state: 'draft', content_hash: makeHash(`list-${db.idCounter}`), entry_count: 0, reason: body.reason, created_at: nowIso, created_by: db.currentUser.username }],
        entries: [],
        matches: [],
      };
      db.managedLists.unshift(list);
      return ok(list, 201);
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/lists\/([^/]+)$/)) && match[1] !== 'dynamic') {
      const list = db.managedLists.find((l) => l.id === match[1]);
      if (!list) return fail(404, 'not_found', 'Managed list not found.');
      return ok(list);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/lists\/([^/]+)\/stage$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const list = db.managedLists.find((l) => l.id === match[1]);
      if (!list) return fail(404, 'not_found', 'Managed list not found.');
      const rawLines = String(body.content || '')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s && !s.startsWith('#'));
      const parsed = rawLines.map((line, i) => {
        const val = line.split(',')[0].trim().toLowerCase();
        const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(val);
        return { id: `st-${Date.now()}-${i}`, kind: isIp ? 'ip' : 'domain', value: val, normalized: val };
      });
      const nextVersion = list.latest_version + 1;
      const newHash = makeHash(`${list.id}-v${nextVersion}-${rawLines.join(',')}`);
      db.idCounter += 1;
      const revId = makeUuid('71000000', db.idCounter);
      list.entries = parsed;
      list.entry_count = parsed.length;
      list.latest_version = nextVersion;
      list.latest_revision_id = revId;
      list.content_hash = newHash;
      list.updated_at = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      list.revisions.unshift({ revision_id: revId, version: nextVersion, state: 'staged', content_hash: newHash, entry_count: parsed.length, reason: body.reason, created_at: list.updated_at, created_by: db.currentUser.username });
      return ok({ list_id: list.id, version: nextVersion, content_hash: newHash, valid_count: parsed.length, invalid_count: 0, preview: parsed.slice(0, 10) });
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/lists\/([^/]+)\/activate$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const list = db.managedLists.find((l) => l.id === match[1]);
      if (!list) return fail(404, 'not_found', 'Managed list not found.');
      if (body.expected_hash !== list.content_hash) return fail(409, 'revision_conflict', 'Content hash mismatch.');
      list.state = 'active';
      list.active_version = list.latest_version;
      list.revisions.forEach((r) => {
        if (r.version === list.latest_version) r.state = 'active';
        else if (r.state === 'active') r.state = 'retired';
      });
      return ok(list);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/lists\/([^/]+)\/retire$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const list = db.managedLists.find((l) => l.id === match[1]);
      if (!list) return fail(404, 'not_found', 'Managed list not found.');
      list.state = 'retired';
      return ok(list);
    }
    if (method === 'DELETE' && (match = path.match(/^\/api\/v1\/lists\/([^/]+)\/versions\/(\d+)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const list = db.managedLists.find((l) => l.id === match[1]);
      if (!list) return fail(404, 'not_found', 'Managed list not found.');
      const rev = list.revisions.find((r) => r.version === Number(match[2]));
      if (rev) rev.state = 'archived';
      return ok({ archived: true, version: Number(match[2]) });
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/lists\/([^/]+)\/entries$/))) {
      const list = db.managedLists.find((l) => l.id === match[1]);
      if (!list) return fail(404, 'not_found', 'Managed list not found.');
      let rows = list.entries;
      if (query.kind) rows = rows.filter((e) => e.kind === query.kind);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/lists\/([^/]+)\/matches$/))) {
      const list = db.managedLists.find((l) => l.id === match[1]);
      if (!list) return fail(404, 'not_found', 'Managed list not found.');
      return ok(paginate(list.matches, query.cursor, query.limit));
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/lists\/([^/]+)\/revisions$/))) {
      const list = db.managedLists.find((l) => l.id === match[1]);
      if (!list) return fail(404, 'not_found', 'Managed list not found.');
      return ok(paginate(list.revisions, query.cursor, query.limit));
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/managed-lists\/([^/]+)\/propose-actions$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const list = db.managedLists.find((l) => l.latest_revision_id === match[1] || l.revisions.some((r) => r.revision_id === match[1]));
      const domainEntries = list ? list.entries.filter((e) => e.kind === 'domain') : [];
      const created = [];
      domainEntries.slice(0, 3).forEach((entry) => {
        db.idCounter += 1;
        const action = {
          id: makeUuid('a0000000', db.idCounter),
          source_id: SOURCE_ID,
          kind: 'domain',
          target: entry.value,
          state: 'queued',
          ttl_seconds: body.ttl_seconds || 3600,
          evidence_refs: [match[1]],
          reason: body.reason,
          revision: 1,
          created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
          updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        };
        db.actions.unshift(action);
        created.push(action);
      });
      return ok({ proposed_count: created.length, actions: created }, 201);
    }

    // Dynamic Lists
    if (method === 'GET' && path === '/api/v1/lists/dynamic') {
      let rows = [...db.dynamicLists];
      if (query.name) rows = rows.filter((d) => d.name.toLowerCase().includes(String(query.name).toLowerCase()));
      if (query.state) rows = rows.filter((d) => d.state === query.state);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'POST' && path === '/api/v1/lists/dynamic') {
      const denied = requireAdmin();
      if (denied) return denied;
      db.idCounter += 1;
      const dlist = {
        id: makeUuid('75000000', db.idCounter),
        name: body.name,
        kind: body.kind || 'client_list',
        state: 'draft',
        schedule_cron: body.schedule_cron || '0 * * * *',
        evaluation_policy: body.evaluation_policy || { lookback_minutes: 60 },
        updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        conditions: [],
        membership: [],
        history: [],
      };
      db.dynamicLists.unshift(dlist);
      return ok(dlist, 201);
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/lists\/dynamic\/([^/]+)$/))) {
      const dlist = db.dynamicLists.find((d) => d.id === match[1]);
      if (!dlist) return fail(404, 'not_found', 'Dynamic list not found.');
      return ok(dlist);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/lists\/dynamic\/([^/]+)\/conditions$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const dlist = db.dynamicLists.find((d) => d.id === match[1]);
      if (!dlist) return fail(404, 'not_found', 'Dynamic list not found.');
      const nextVer = dlist.conditions.length + 1;
      const cond = {
        id: `cond-${Date.now()}`,
        version: nextVer,
        state: 'draft',
        composition: body.composition,
        predicates: body.predicates || [],
        content_hash: makeHash(`${dlist.id}-cond-${nextVer}`),
        reason: body.reason,
        created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      };
      dlist.conditions.unshift(cond);
      return ok(cond);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/lists\/dynamic\/([^/]+)\/conditions\/(\d+)\/(activate|retire|archive)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const dlist = db.dynamicLists.find((d) => d.id === match[1]);
      if (!dlist) return fail(404, 'not_found', 'Dynamic list not found.');
      const cond = dlist.conditions.find((c) => c.version === Number(match[2]));
      if (!cond) return fail(404, 'not_found', 'Condition revision not found.');
      const action = match[3];
      if (action === 'activate') {
        dlist.conditions.forEach((c) => {
          if (c.state === 'active') c.state = 'retired';
        });
        cond.state = 'active';
        dlist.state = 'active';
      } else if (action === 'retire') {
        cond.state = 'retired';
      } else {
        cond.state = 'archived';
      }
      return ok(cond);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/lists\/dynamic\/([^/]+)\/(preview|evaluate)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const dlist = db.dynamicLists.find((d) => d.id === match[1]);
      if (!dlist) return fail(404, 'not_found', 'Dynamic list not found.');
      const cond = dlist.conditions.find((c) => c.id === body.condition_revision_id) || dlist.conditions[0];
      const thresholdPred = cond?.predicates?.find((p) => p.predicate === 'score_threshold');
      const threshold = Number(thresholdPred?.threshold ?? 200);
      const matched = db.clients.filter((c) => c.score >= threshold);
      const summary = {
        inspected_clients: db.clients.length,
        eligible_clients: db.clients.filter((c) => c.baseline_readiness === 'ready').length,
        matched_clients: matched.length,
        window_minutes: body.window_minutes || 60,
        matches: matched.map((c) => ({ client_id: c.id, ip: c.ip, hostname: c.hostname, score: c.score })),
      };
      if (match[2] === 'evaluate') {
        const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
        dlist.membership = matched.map((c) => ({ client_id: c.id, ip: c.ip, hostname: c.hostname, score: c.score, matched_at: nowIso }));
        dlist.history.unshift({ event: 'evaluated', added: matched.length, removed: 0, total: matched.length, evaluated_at: nowIso, reason: body.reason });
      }
      return ok(summary);
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/lists\/dynamic\/([^/]+)\/membership$/))) {
      const dlist = db.dynamicLists.find((d) => d.id === match[1]);
      if (!dlist) return fail(404, 'not_found', 'Dynamic list not found.');
      return ok(paginate(dlist.membership, query.cursor, query.limit));
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/lists\/dynamic\/([^/]+)\/membership\/history$/))) {
      const dlist = db.dynamicLists.find((d) => d.id === match[1]);
      if (!dlist) return fail(404, 'not_found', 'Dynamic list not found.');
      return ok(paginate(dlist.history, query.cursor, query.limit));
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/lists\/dynamic\/([^/]+)\/export$/))) {
      const dlist = db.dynamicLists.find((d) => d.id === match[1]);
      if (!dlist) return fail(404, 'not_found', 'Dynamic list not found.');
      if (query.format === 'txt') {
        return ok(dlist.membership.map((m) => m.ip).join('\n'));
      }
      const header = 'client_id,ip,hostname,score,matched_at';
      const rows = dlist.membership.map((m) => [m.client_id, m.ip, m.hostname, m.score, m.matched_at].map(csvCell).join(','));
      return ok([header, ...rows].join('\n'));
    }

    // Rules
    if (method === 'GET' && path === '/api/v1/rule-schemas') {
      return ok({ schemas: db.ruleSchemas });
    }
    if (method === 'GET' && path === '/api/v1/rules') {
      let rows = [...db.rules];
      if (query.family) rows = rows.filter((r) => r.family === query.family);
      if (query.detector_kind) rows = rows.filter((r) => r.detector_kind === query.detector_kind);
      if (query.state) rows = rows.filter((r) => r.state === query.state);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'POST' && path === '/api/v1/rules') {
      const denied = requireAdmin();
      if (denied) return denied;
      const rule = {
        rule_id: body.rule_id,
        detector_kind: body.detector_kind,
        family: body.family,
        version: 1,
        revision: 1,
        state: 'draft',
        severity: body.severity,
        window_size: body.window_size,
        cooldown_seconds: Number(body.cooldown_seconds),
        content_hash: makeHash(`rule-${body.rule_id}-1`),
        conditions: body.conditions || {},
        reason: body.reason,
        updated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      };
      db.rules.unshift(rule);
      return ok(rule, 201);
    }
    if (method === 'POST' && path === '/api/v1/rules/simulate') {
      const denied = requireAdmin();
      if (denied) return denied;
      const rule = db.rules.find((r) => r.rule_id === body.rule_id && r.version === Number(body.version));
      if (!rule) return fail(404, 'not_found', 'Rule version not found.');
      const matchedClients = db.clients.filter((c) => c.score >= (rule.severity === 'critical' ? 500 : rule.severity === 'high' ? 300 : 180));
      return ok({
        rule_id: rule.rule_id,
        version: rule.version,
        windows_evaluated: Math.min(Number(body.max_windows) || 100, 96),
        matches_found: matchedClients.length * 2,
        sample_matches: matchedClients.map((c) => ({
          window_start: db.isoAgo(90),
          client_id: c.id,
          client_ip: c.ip,
          score_delta: Math.min(250, Math.round(c.score * 0.35)),
          reason: `Simulated match against ${rule.detector_kind} conditions`,
        })),
      });
    }
    if (method === 'GET' && (match = path.match(/^\/api\/v1\/rules\/([^/]+)\/versions$/))) {
      const rows = db.rules.filter((r) => r.rule_id === match[1]);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'PATCH' && (match = path.match(/^\/api\/v1\/rules\/([^/]+)\/versions\/(\d+)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const rule = db.rules.find((r) => r.rule_id === match[1] && r.version === Number(match[2]));
      if (!rule) return fail(404, 'not_found', 'Rule version not found.');
      if (Number(body.expected_revision) !== rule.revision) return fail(409, 'revision_conflict', 'Rule revision mismatch.');
      rule.severity = body.severity;
      rule.window_size = body.window_size;
      rule.cooldown_seconds = Number(body.cooldown_seconds);
      rule.conditions = body.conditions;
      rule.reason = body.reason;
      rule.revision += 1;
      rule.content_hash = makeHash(`${rule.rule_id}-v${rule.version}-r${rule.revision}`);
      rule.updated_at = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      return ok(rule);
    }
    if (method === 'DELETE' && (match = path.match(/^\/api\/v1\/rules\/([^/]+)\/versions\/(\d+)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const rule = db.rules.find((r) => r.rule_id === match[1] && r.version === Number(match[2]));
      if (!rule) return fail(404, 'not_found', 'Rule version not found.');
      rule.state = 'archived';
      rule.revision += 1;
      return ok(rule);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/rules\/([^/]+)\/versions\/(\d+)\/(activate|retire)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const rule = db.rules.find((r) => r.rule_id === match[1] && r.version === Number(match[2]));
      if (!rule) return fail(404, 'not_found', 'Rule version not found.');
      rule.state = match[3] === 'activate' ? 'active' : 'retired';
      rule.revision += 1;
      rule.reason = body.reason;
      return ok(rule);
    }

    // Scoring
    if (method === 'GET' && path === '/api/v1/scoring/revisions') {
      let rows = [...db.scoringRevisions];
      if (query.state) rows = rows.filter((r) => r.state === query.state);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'POST' && path === '/api/v1/scoring/revisions') {
      const denied = requireAdmin();
      if (denied) return denied;
      db.idCounter += 1;
      const maxNum = db.scoringRevisions.reduce((m, r) => Math.max(m, r.revision_number), 0);
      const rev = {
        id: makeUuid('80000000', db.idCounter),
        revision_number: maxNum + 1,
        state: 'draft',
        content_hash: makeHash(`score-${db.idCounter}`),
        reason: body.reason,
        created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        created_by: db.currentUser.username,
        payload: body.payload || {
          weights: { threat_intel: 250, exfiltration: 220, c2: 200, dga: 150, resolution: 100, volume: 80 },
          decay_half_life_minutes: 60,
          same_family_mode: 'decayed_max',
        },
      };
      db.scoringRevisions.unshift(rev);
      return ok(rev, 201);
    }
    if (method === 'PATCH' && (match = path.match(/^\/api\/v1\/scoring\/revisions\/([^/]+)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const rev = db.scoringRevisions.find((r) => r.id === match[1]);
      if (!rev) return fail(404, 'not_found', 'Scoring revision not found.');
      if (body.expected_hash !== rev.content_hash) return fail(409, 'revision_conflict', 'Hash mismatch.');
      rev.payload = body.payload;
      rev.reason = body.reason;
      rev.content_hash = makeHash(`${rev.id}-${JSON.stringify(body.payload)}`);
      return ok(rev);
    }
    if (method === 'DELETE' && (match = path.match(/^\/api\/v1\/scoring\/revisions\/([^/]+)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const rev = db.scoringRevisions.find((r) => r.id === match[1]);
      if (!rev) return fail(404, 'not_found', 'Scoring revision not found.');
      rev.state = 'archived';
      return ok(rev);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/scoring\/revisions\/([^/]+)\/activate$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const rev = db.scoringRevisions.find((r) => r.id === match[1]);
      if (!rev) return fail(404, 'not_found', 'Scoring revision not found.');
      if (body.expected_hash !== rev.content_hash) return fail(409, 'revision_conflict', 'Hash mismatch.');
      db.scoringRevisions.forEach((r) => {
        if (r.state === 'active') r.state = 'retired';
      });
      rev.state = 'active';
      return ok(rev);
    }

    // Settings
    if (method === 'GET' && path === '/api/v1/settings') {
      return ok(db.settings);
    }
    if (method === 'PATCH' && path === '/api/v1/settings') {
      const denied = requireAdmin();
      if (denied) return denied;
      if (Number(body.revision) !== db.settings.revision) {
        return fail(409, 'revision_conflict', `Expected settings revision ${db.settings.revision}.`);
      }
      db.settings.settings = { ...db.settings.settings, ...(body.changes || {}) };
      db.settings.revision += 1;
      db.settings.updated_at = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      return ok(db.settings, 202);
    }

    // Users
    if (method === 'GET' && path === '/api/v1/users') {
      const denied = requireAdmin();
      if (denied) return denied;
      return ok(paginate(db.users, query.cursor, query.limit));
    }
    if (method === 'POST' && path === '/api/v1/users') {
      const denied = requireAdmin();
      if (denied) return denied;
      if (db.users.some((u) => u.username === body.username)) {
        return fail(409, 'duplicate_username', 'Username already exists.');
      }
      db.idCounter += 1;
      const user = {
        id: makeUuid('10000000', db.idCounter),
        username: body.username,
        role: body.role,
        active: true,
        created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        last_login_at: null,
      };
      db.users.push(user);
      return ok(user, 201);
    }
    if (method === 'PATCH' && (match = path.match(/^\/api\/v1\/users\/([^/]+)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const user = db.users.find((u) => u.id === match[1]);
      if (!user) return fail(404, 'not_found', 'User not found.');
      if (body.role) user.role = body.role;
      if (typeof body.active === 'boolean') user.active = body.active;
      return ok(user);
    }

    // Whitelist
    if (method === 'GET' && path === '/api/v1/whitelist') {
      return ok(paginate(db.whitelist, query.cursor, query.limit));
    }
    if (method === 'POST' && path === '/api/v1/whitelist') {
      const denied = requireAdmin();
      if (denied) return denied;
      db.idCounter += 1;
      const entry = {
        id: makeUuid('90000000', db.idCounter),
        kind: body.kind,
        scope: body.scope,
        value: body.value,
        purpose: body.purpose,
        source_id: body.source_id || null,
        expires_at: body.expires_at || null,
        revision: 1,
        status: 'active',
        reason: body.reason,
        created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      };
      db.whitelist.unshift(entry);
      return ok(entry, 201);
    }
    if (method === 'DELETE' && (match = path.match(/^\/api\/v1\/whitelist\/([^/]+)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const entry = db.whitelist.find((w) => w.id === match[1]);
      if (!entry) return fail(404, 'not_found', 'Whitelist entry not found.');
      entry.status = 'revoked';
      entry.reason = body.reason;
      entry.revision += 1;
      return ok(null, 204);
    }

    // Response Actions
    if (method === 'GET' && path === '/api/v1/actions') {
      let rows = [...db.actions];
      if (query.state) rows = rows.filter((a) => a.state === query.state);
      return ok(paginate(rows, query.cursor, query.limit));
    }
    if (method === 'POST' && path === '/api/v1/actions') {
      const denied = requireAdmin();
      if (denied) return denied;
      db.idCounter += 1;
      const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      const action = {
        id: makeUuid('a0000000', db.idCounter),
        source_id: body.source_id,
        kind: body.kind,
        target: body.target,
        state: 'queued',
        ttl_seconds: Number(body.ttl_seconds),
        evidence_refs: Array.isArray(body.evidence_refs) ? body.evidence_refs : [],
        reason: body.reason,
        revision: 1,
        created_at: nowIso,
        updated_at: nowIso,
      };
      db.actions.unshift(action);
      return ok(action, 201);
    }
    if (method === 'POST' && (match = path.match(/^\/api\/v1\/actions\/([^/]+)\/(approve|reject|rollback)$/))) {
      const denied = requireAdmin();
      if (denied) return denied;
      const action = db.actions.find((a) => a.id === match[1]);
      if (!action) return fail(404, 'not_found', 'Action not found.');
      if (Number(body.revision) !== action.revision) {
        return fail(409, 'revision_conflict', `Expected revision ${action.revision}.`);
      }
      const op = match[2];
      action.state = op === 'approve' ? 'approved' : op === 'reject' ? 'rejected' : 'rollback_pending';
      action.reason = body.reason;
      action.revision += 1;
      action.updated_at = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      return ok(action, op === 'reject' ? 200 : 202);
    }

    return fail(404, 'not_found', `No demo handler for ${method} ${path}`);
  };
}
