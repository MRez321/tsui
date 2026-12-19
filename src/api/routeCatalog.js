/**
 * Complete Threat-Sentinel API route catalog matching route-inventory_e6fd9764.json
 * and openapi_5829e247.json. Powers the interactive API Explorer view.
 */
export const ROUTE_CATALOG = [
  // Authentication
  { method: 'POST', path: '/api/v1/auth/login', tag: 'authentication', auth: 'none', csrf: 'X-Login-CSRF', summary: 'Create opaque session cookie and CSRF token' },
  { method: 'POST', path: '/api/v1/auth/logout', tag: 'authentication', auth: 'any', csrf: 'X-CSRF-Token', summary: 'Revoke current server-side session' },
  { method: 'GET', path: '/api/v1/auth/session', tag: 'authentication', auth: 'any', csrf: 'none', summary: 'Return authenticated principal and role' },

  // System
  { method: 'GET', path: '/api/v1/system/health', tag: 'system', auth: 'any', csrf: 'none', summary: 'Engine heartbeat, database status, jobs, freshness, and analysis stages' },

  // Events
  { method: 'GET', path: '/api/v1/events', tag: 'events', auth: 'any', csrf: 'none', summary: 'Keyset-paginated global DNS event search' },
  { method: 'GET', path: '/api/v1/events/count', tag: 'events', auth: 'any', csrf: 'none', summary: 'Count DNS events matching filters' },
  { method: 'GET', path: '/api/v1/events/page', tag: 'events', auth: 'any', csrf: 'none', summary: 'Offset-paginated DNS event search' },
  { method: 'GET', path: '/api/v1/events/export', tag: 'events', auth: 'any', csrf: 'none', summary: 'Export matching events as CSV (formula-safe)' },

  // Clients
  { method: 'GET', path: '/api/v1/clients', tag: 'clients', auth: 'any', csrf: 'none', summary: 'Filterable client inventory' },
  { method: 'GET', path: '/api/v1/clients/{client_id}', tag: 'clients', auth: 'any', csrf: 'none', summary: 'Client detail record' },
  { method: 'GET', path: '/api/v1/clients/{client_id}/summary', tag: 'clients', auth: 'any', csrf: 'none', summary: 'Client score, confidence, readiness, and health summary' },
  { method: 'GET', path: '/api/v1/clients/{client_id}/events', tag: 'clients', auth: 'any', csrf: 'none', summary: 'Bounded DNS events for a client' },
  { method: 'GET', path: '/api/v1/clients/{client_id}/risk', tag: 'clients', auth: 'any', csrf: 'none', summary: 'Risk score history for a client' },
  { method: 'GET', path: '/api/v1/clients/{client_id}/metrics', tag: 'clients', auth: 'any', csrf: 'none', summary: 'Windowed metrics for a client' },
  { method: 'GET', path: '/api/v1/clients/{client_id}/alerts', tag: 'clients', auth: 'any', csrf: 'none', summary: 'Alerts attributed to a client' },
  { method: 'GET', path: '/api/v1/clients/{client_id}/domains', tag: 'clients', auth: 'any', csrf: 'none', summary: 'Ranked domains queried by a client' },
  { method: 'GET', path: '/api/v1/clients/{client_id}/timeline', tag: 'clients', auth: 'any', csrf: 'none', summary: 'Unified observed/inferred timeline for a client' },

  // Alerts
  { method: 'GET', path: '/api/v1/alerts', tag: 'alerts', auth: 'any', csrf: 'none', summary: 'List alerts with status, severity, and source filters' },
  { method: 'PATCH', path: '/api/v1/alerts/{alert_id}', tag: 'alerts', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Update alert status/reason (optimistic revision)' },
  { method: 'POST', path: '/api/v1/alerts/{alert_id}/feedback', tag: 'alerts', auth: 'any', csrf: 'X-CSRF-Token', summary: 'Submit analyst feedback label' },

  // Incidents
  { method: 'GET', path: '/api/v1/incidents', tag: 'incidents', auth: 'any', csrf: 'none', summary: 'List incidents' },
  { method: 'POST', path: '/api/v1/incidents', tag: 'incidents', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Create incident from alert IDs' },
  { method: 'GET', path: '/api/v1/incidents/{incident_id}', tag: 'incidents', auth: 'any', csrf: 'none', summary: 'Incident detail with observed, inferred, and analyst records' },
  { method: 'PATCH', path: '/api/v1/incidents/{incident_id}', tag: 'incidents', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Update incident status or assignee' },
  { method: 'POST', path: '/api/v1/incidents/{incident_id}/notes', tag: 'incidents', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Append analyst note to incident' },

  // Domains & Threat Intel
  { method: 'GET', path: '/api/v1/domains', tag: 'domains', auth: 'any', csrf: 'none', summary: 'Search observed DNS domains' },
  { method: 'GET', path: '/api/v1/feeds', tag: 'threat-intelligence', auth: 'any', csrf: 'none', summary: 'List threat intelligence feed runs' },
  { method: 'GET', path: '/api/v1/threat-intel', tag: 'threat-intelligence', auth: 'any', csrf: 'none', summary: 'Search threat intelligence indicators' },

  // Managed Lists
  { method: 'GET', path: '/api/v1/lists', tag: 'lists', auth: 'any', csrf: 'none', summary: 'List managed intelligence lists' },
  { method: 'POST', path: '/api/v1/lists', tag: 'lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Create draft managed list' },
  { method: 'GET', path: '/api/v1/lists/{list_id}', tag: 'lists', auth: 'any', csrf: 'none', summary: 'Managed list detail' },
  { method: 'POST', path: '/api/v1/lists/{list_id}/stage', tag: 'lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Stage TXT/CSV content with validation preview' },
  { method: 'POST', path: '/api/v1/lists/{list_id}/activate', tag: 'lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Activate staged list revision (expected_hash)' },
  { method: 'POST', path: '/api/v1/lists/{list_id}/retire', tag: 'lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Retire active managed list' },
  { method: 'DELETE', path: '/api/v1/lists/{list_id}/versions/{version}', tag: 'lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Archive draft list version' },
  { method: 'GET', path: '/api/v1/lists/{list_id}/entries', tag: 'lists', auth: 'any', csrf: 'none', summary: 'List entries for a managed list' },
  { method: 'GET', path: '/api/v1/lists/{list_id}/matches', tag: 'lists', auth: 'any', csrf: 'none', summary: 'Domain match summary' },
  { method: 'GET', path: '/api/v1/lists/{list_id}/revisions', tag: 'lists', auth: 'any', csrf: 'none', summary: 'Managed list revision history' },
  { method: 'POST', path: '/api/v1/managed-lists/{list_revision_id}/propose-actions', tag: 'managed-list-actions', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Convert eligible revision domains into response action proposals' },

  // Dynamic Lists
  { method: 'GET', path: '/api/v1/lists/dynamic', tag: 'dynamic-lists', auth: 'any', csrf: 'none', summary: 'List dynamic client list definitions' },
  { method: 'POST', path: '/api/v1/lists/dynamic', tag: 'dynamic-lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Create dynamic client list' },
  { method: 'GET', path: '/api/v1/lists/dynamic/{list_id}', tag: 'dynamic-lists', auth: 'any', csrf: 'none', summary: 'Dynamic list definition detail' },
  { method: 'POST', path: '/api/v1/lists/dynamic/{list_id}/conditions', tag: 'dynamic-lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Stage condition revision' },
  { method: 'GET', path: '/api/v1/lists/dynamic/{list_id}/conditions/{version}', tag: 'dynamic-lists', auth: 'any', csrf: 'none', summary: 'Condition revision detail' },
  { method: 'POST', path: '/api/v1/lists/dynamic/{list_id}/conditions/{version}/activate', tag: 'dynamic-lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Activate condition revision' },
  { method: 'POST', path: '/api/v1/lists/dynamic/{list_id}/conditions/{version}/retire', tag: 'dynamic-lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Retire condition revision' },
  { method: 'POST', path: '/api/v1/lists/dynamic/{list_id}/conditions/{version}/archive', tag: 'dynamic-lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Archive condition revision' },
  { method: 'POST', path: '/api/v1/lists/dynamic/{list_id}/preview', tag: 'dynamic-lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Bounded read-only condition preview' },
  { method: 'POST', path: '/api/v1/lists/dynamic/{list_id}/evaluate', tag: 'dynamic-lists', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Evaluate and update dynamic list membership' },
  { method: 'GET', path: '/api/v1/lists/dynamic/{list_id}/membership', tag: 'dynamic-lists', auth: 'any', csrf: 'none', summary: 'Current dynamic list membership' },
  { method: 'GET', path: '/api/v1/lists/dynamic/{list_id}/membership/history', tag: 'dynamic-lists', auth: 'any', csrf: 'none', summary: 'Membership change history' },
  { method: 'GET', path: '/api/v1/lists/dynamic/{list_id}/export', tag: 'dynamic-lists', auth: 'any', csrf: 'none', summary: 'Export dynamic list membership as CSV or TXT' },

  // Rules
  { method: 'GET', path: '/api/v1/rule-schemas', tag: 'rules', auth: 'any', csrf: 'none', summary: 'Supported safe detector schemas' },
  { method: 'GET', path: '/api/v1/rules', tag: 'rules', auth: 'any', csrf: 'none', summary: 'List detection rules' },
  { method: 'POST', path: '/api/v1/rules', tag: 'rules', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Create draft rule' },
  { method: 'POST', path: '/api/v1/rules/simulate', tag: 'rules', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Run read-only bounded simulation' },
  { method: 'GET', path: '/api/v1/rules/{rule_id}/versions', tag: 'rules', auth: 'any', csrf: 'none', summary: 'List versions for a rule' },
  { method: 'GET', path: '/api/v1/rules/{rule_id}/versions/{version}', tag: 'rules', auth: 'any', csrf: 'none', summary: 'Get specific rule version' },
  { method: 'PATCH', path: '/api/v1/rules/{rule_id}/versions/{version}', tag: 'rules', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Update draft rule version' },
  { method: 'DELETE', path: '/api/v1/rules/{rule_id}/versions/{version}', tag: 'rules', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Archive draft rule version' },
  { method: 'POST', path: '/api/v1/rules/{rule_id}/versions/{version}/activate', tag: 'rules', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Activate rule version' },
  { method: 'POST', path: '/api/v1/rules/{rule_id}/versions/{version}/retire', tag: 'rules', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Retire active rule version' },

  // Scoring
  { method: 'GET', path: '/api/v1/scoring/revisions', tag: 'scoring', auth: 'any', csrf: 'none', summary: 'List scoring configuration revisions' },
  { method: 'POST', path: '/api/v1/scoring/revisions', tag: 'scoring', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Create draft scoring revision' },
  { method: 'PATCH', path: '/api/v1/scoring/revisions/{revision_id}', tag: 'scoring', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Update draft scoring revision' },
  { method: 'DELETE', path: '/api/v1/scoring/revisions/{revision_id}', tag: 'scoring', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Archive draft scoring revision' },
  { method: 'POST', path: '/api/v1/scoring/revisions/{revision_id}/activate', tag: 'scoring', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Activate scoring revision' },

  // Settings & Users
  { method: 'GET', path: '/api/v1/settings', tag: 'settings', auth: 'any', csrf: 'none', summary: 'Get redacted baseline settings' },
  { method: 'PATCH', path: '/api/v1/settings', tag: 'settings', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Patch baseline settings (revision required)' },
  { method: 'GET', path: '/api/v1/users', tag: 'users', auth: 'admin', csrf: 'none', summary: 'List operator and admin users' },
  { method: 'POST', path: '/api/v1/users', tag: 'users', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Create user account' },
  { method: 'PATCH', path: '/api/v1/users/{user_id}', tag: 'users', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Update user role, active flag, or password' },

  // Whitelist & Actions
  { method: 'GET', path: '/api/v1/whitelist', tag: 'response-whitelist', auth: 'any', csrf: 'none', summary: 'List response whitelist entries' },
  { method: 'POST', path: '/api/v1/whitelist', tag: 'response-whitelist', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Create whitelist entry' },
  { method: 'DELETE', path: '/api/v1/whitelist/{entry_id}', tag: 'response-whitelist', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Revoke whitelist entry' },
  { method: 'GET', path: '/api/v1/actions', tag: 'response-actions', auth: 'any', csrf: 'none', summary: 'List queued/approved/executed response actions' },
  { method: 'POST', path: '/api/v1/actions', tag: 'response-actions', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Propose exact-domain response action (Idempotency-Key)' },
  { method: 'POST', path: '/api/v1/actions/{action_id}/approve', tag: 'response-actions', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Approve queued response action' },
  { method: 'POST', path: '/api/v1/actions/{action_id}/reject', tag: 'response-actions', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Reject queued response action' },
  { method: 'POST', path: '/api/v1/actions/{action_id}/rollback', tag: 'response-actions', auth: 'admin', csrf: 'X-CSRF-Token', summary: 'Request rollback of an approved/executed action' },
];
