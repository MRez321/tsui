/**
 * Threat-Sentinel Centralized JavaScript API Client
 *
 * Pure ES module wrapping every route in the Threat-Sentinel OpenAPI 3.1.0
 * specification (auth, system health, events, clients, alerts, incidents,
 * domains, feeds, threat-intel, managed lists, dynamic lists, rules &
 * simulator, scoring revisions, settings, users, whitelist, response actions,
 * and managed-list action proposals).
 *
 * Features:
 * - Configurable base URL (default: same-origin proxy "" so /api/v1/* works)
 * - Automatic credentials ('include') for HttpOnly ts_session cookies
 * - Automatic X-CSRF-Token header injection on mutations (captured from login)
 * - Automatic X-Login-CSRF cookie forwarding on login
 * - Automatic Idempotency-Key generation for action proposals
 * - Normalized APIError class handling both { error: { code, message, request_id, fields } }
 *   and FastAPI 422 { detail: [...] } payloads
 * - Pluggable transport handler for offline / interactive Demo Sandbox mode
 */

const STORAGE_BASE_URL_KEY = 'ts_api_base_url';
const STORAGE_MODE_KEY = 'ts_api_mode';

export class ApiError extends Error {
  /**
   * @param {object} options
   * @param {number} options.status
   * @param {string} options.code
   * @param {string} options.message
   * @param {string|null} [options.requestId]
   * @param {Array<object>} [options.fields]
   * @param {unknown} [options.raw]
   */
  constructor({ status, code, message, requestId = null, fields = [], raw = null }) {
    super(message || `Request failed with status ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.code = code || 'request_failed';
    this.requestId = requestId;
    this.fields = fields;
    this.raw = raw;
  }
}

/**
 * Strip trailing slashes from a configured API base URL.
 * @param {string} url
 * @returns {string}
 */
export function normalizeBaseUrl(url) {
  if (!url) return '';
  return String(url).trim().replace(/\/+$/, '');
}

/**
 * Build a URL query string ignoring null, undefined, and empty-string entries.
 * @param {Record<string, unknown>} [params]
 * @returns {string}
 */
export function buildQueryString(params = {}) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value === undefined || value === null || value === '') return;
    search.set(key, String(value));
  });
  const qs = search.toString();
  return qs ? `?${qs}` : '';
}

/**
 * Safely encode a single path segment.
 * @param {string|number} value
 * @returns {string}
 */
function seg(value) {
  return encodeURIComponent(String(value));
}

/**
 * Read a cookie value by name (browser environment only).
 * @param {string} name
 * @returns {string|null}
 */
export function readCookie(name) {
  if (typeof document === 'undefined' || !document.cookie) return null;
  const prefix = `${name}=`;
  const parts = document.cookie.split(';');
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return null;
}

/**
 * Generate a UUIDv4-like idempotency key without external libraries.
 * @returns {string}
 */
export function createIdempotencyKey() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return 'ts-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 12);
}

/**
 * Normalize an error response payload from Threat-Sentinel or FastAPI.
 * @param {number} status
 * @param {unknown} payload
 * @returns {ApiError}
 */
export function parseErrorPayload(status, payload) {
  if (payload && typeof payload === 'object') {
    const errObj = /** @type {any} */ (payload).error;
    if (errObj && typeof errObj === 'object') {
      return new ApiError({
        status,
        code: errObj.code || `http_${status}`,
        message: errObj.message || `Request failed (${status})`,
        requestId: errObj.request_id || null,
        fields: Array.isArray(errObj.fields) ? errObj.fields : [],
        raw: payload,
      });
    }
    const detail = /** @type {any} */ (payload).detail;
    if (Array.isArray(detail)) {
      const fields = detail.map((item) => ({
        loc: Array.isArray(item.loc) ? item.loc.join('.') : String(item.loc || ''),
        msg: item.msg || 'Invalid value',
        type: item.type || 'validation_error',
      }));
      return new ApiError({
        status,
        code: 'validation_failed',
        message: fields.map((f) => (f.loc ? `${f.loc}: ${f.msg}` : f.msg)).join('; ') || 'Validation failed',
        fields,
        raw: payload,
      });
    }
    if (typeof detail === 'string') {
      return new ApiError({
        status,
        code: `http_${status}`,
        message: detail,
        raw: payload,
      });
    }
  }
  return new ApiError({
    status,
    code: `http_${status}`,
    message: status === 0 ? 'Network error: API server unreachable' : `Request failed with HTTP ${status}`,
    raw: payload,
  });
}

/**
 * Create a Threat-Sentinel API client instance.
 *
 * @param {object} [initialConfig]
 * @param {string} [initialConfig.baseUrl]
 * @param {'live'|'demo'} [initialConfig.mode]
 * @param {Function|null} [initialConfig.demoTransport]
 * @param {Function|null} [initialConfig.onUnauthorized]
 */
export function createThreatSentinelClient(initialConfig = {}) {
  const persistedBase =
    typeof window !== 'undefined' && window.localStorage
      ? window.localStorage.getItem(STORAGE_BASE_URL_KEY)
      : null;
  const persistedMode =
    typeof window !== 'undefined' && window.localStorage
      ? window.localStorage.getItem(STORAGE_MODE_KEY)
      : null;

  const state = {
    baseUrl: normalizeBaseUrl(initialConfig.baseUrl ?? persistedBase ?? ''),
    mode: /** @type {'live'|'demo'} */ (
      initialConfig.mode ?? (persistedMode === 'live' ? 'live' : 'demo')
    ),
    csrfToken: /** @type {string|null} */ (null),
    demoTransport: initialConfig.demoTransport || null,
    onUnauthorized: initialConfig.onUnauthorized || null,
  };

  function setBaseUrl(url) {
    state.baseUrl = normalizeBaseUrl(url);
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(STORAGE_BASE_URL_KEY, state.baseUrl);
    }
  }

  function getBaseUrl() {
    return state.baseUrl;
  }

  function setMode(mode) {
    state.mode = mode === 'live' ? 'live' : 'demo';
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(STORAGE_MODE_KEY, state.mode);
    }
  }

  function getMode() {
    return state.mode;
  }

  function setDemoTransport(fn) {
    state.demoTransport = typeof fn === 'function' ? fn : null;
  }

  function setCsrfToken(token) {
    state.csrfToken = token || null;
  }

  function getCsrfToken() {
    return state.csrfToken;
  }

  function setUnauthorizedHandler(fn) {
    state.onUnauthorized = typeof fn === 'function' ? fn : null;
  }

  /**
   * Core request executor used by every endpoint method and the API Explorer.
   *
   * @param {string} method
   * @param {string} path
   * @param {object} [options]
   * @param {Record<string, unknown>} [options.query]
   * @param {unknown} [options.body]
   * @param {Record<string, string>} [options.headers]
   * @param {'json'|'text'} [options.responseType]
   * @param {boolean} [options.skipAuthEvent]
   * @param {boolean} [options.requiresCsrf]
   * @param {string} [options.idempotencyKey]
   * @returns {Promise<any>}
   */
  async function request(method, path, options = {}) {
    const upperMethod = method.toUpperCase();
    const query = options.query || {};
    const qs = buildQueryString(query);
    const fullPath = `${path}${qs}`;
    const responseType = options.responseType || 'json';

    const headers = {
      Accept: responseType === 'text' ? 'text/csv, text/plain, */*' : 'application/json',
      ...(options.headers || {}),
    };

    const isMutation = ['POST', 'PATCH', 'PUT', 'DELETE'].includes(upperMethod);
    const requiresCsrf = options.requiresCsrf !== undefined ? options.requiresCsrf : isMutation;

    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    if (upperMethod === 'POST' && path === '/api/v1/auth/login') {
      const loginCsrf = readCookie('ts_login_csrf');
      if (loginCsrf && !headers['X-Login-CSRF']) {
        headers['X-Login-CSRF'] = loginCsrf;
      }
    } else if (requiresCsrf && state.csrfToken && !headers['X-CSRF-Token']) {
      headers['X-CSRF-Token'] = state.csrfToken;
    }

    if (options.idempotencyKey) {
      headers['Idempotency-Key'] = options.idempotencyKey;
    }

    // Route through deterministic sandbox transport when in demo mode
    if (state.mode === 'demo' && state.demoTransport) {
      try {
        const result = await state.demoTransport({
          method: upperMethod,
          path,
          query,
          body: options.body,
          headers,
          responseType,
        });
        if (result && result.status === 204) return null;
        if (result && result.status >= 400) {
          const err = parseErrorPayload(result.status, result.data);
          if (err.status === 401 && !options.skipAuthEvent && state.onUnauthorized) {
            state.onUnauthorized(err);
          }
          throw err;
        }
        return result ? result.data : null;
      } catch (err) {
        if (err instanceof ApiError) throw err;
        throw parseErrorPayload(500, { error: { code: 'demo_error', message: err.message } });
      }
    }

    const url = `${state.baseUrl}${fullPath}`;
    let response;
    try {
      response = await fetch(url, {
        method: upperMethod,
        credentials: 'include',
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      });
    } catch (networkErr) {
      throw new ApiError({
        status: 0,
        code: 'network_error',
        message: `Cannot reach ${state.baseUrl || window.location.origin}${path}. Check the server URL or switch to Demo mode.`,
        raw: networkErr,
      });
    }

    if (response.status === 204) {
      return null;
    }

    if (!response.ok) {
      let errPayload = null;
      const contentType = response.headers.get('content-type') || '';
      if (contentType.includes('application/json')) {
        errPayload = await response.json().catch(() => null);
      } else {
        const txt = await response.text().catch(() => '');
        errPayload = txt ? { error: { code: `http_${response.status}`, message: txt } } : null;
      }
      const err = parseErrorPayload(response.status, errPayload);
      if (err.status === 401 && !options.skipAuthEvent && state.onUnauthorized) {
        state.onUnauthorized(err);
      }
      throw err;
    }

    if (responseType === 'text') {
      return response.text();
    }

    const contentType = response.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      return response.json();
    }
    return response.text();
  }

  // ---------------------------------------------------------------------------
  // Resource namespaces mirroring every tag & route in openapi_5829e247.json
  // ---------------------------------------------------------------------------

  const auth = {
    async login(credentials) {
      const data = await request('POST', '/api/v1/auth/login', {
        body: credentials,
        requiresCsrf: false,
        skipAuthEvent: true,
      });
      if (data && data.csrf_token) {
        state.csrfToken = data.csrf_token;
      }
      return data;
    },
    async logout() {
      try {
        return await request('POST', '/api/v1/auth/logout', { skipAuthEvent: true });
      } finally {
        state.csrfToken = null;
      }
    },
    getSession() {
      return request('GET', '/api/v1/auth/session', { skipAuthEvent: true });
    },
  };

  const system = {
    health() {
      return request('GET', '/api/v1/system/health');
    },
    live() {
      return request('GET', '/health/live', { skipAuthEvent: true });
    },
    ready() {
      return request('GET', '/health/ready', { skipAuthEvent: true });
    },
  };

  const events = {
    list(params = {}) {
      return request('GET', '/api/v1/events', { query: params });
    },
    page(params = {}) {
      return request('GET', '/api/v1/events/page', { query: params });
    },
    count(params = {}) {
      return request('GET', '/api/v1/events/count', { query: params });
    },
    exportCsv(params = {}) {
      return request('GET', '/api/v1/events/export', { query: params, responseType: 'text' });
    },
  };

  const clients = {
    list(params = {}) {
      return request('GET', '/api/v1/clients', { query: params });
    },
    get(clientId) {
      return request('GET', `/api/v1/clients/${seg(clientId)}`);
    },
    summary(clientId, params = {}) {
      return request('GET', `/api/v1/clients/${seg(clientId)}/summary`, { query: params });
    },
    events(clientId, params = {}) {
      return request('GET', `/api/v1/clients/${seg(clientId)}/events`, { query: params });
    },
    risk(clientId, params = {}) {
      return request('GET', `/api/v1/clients/${seg(clientId)}/risk`, { query: params });
    },
    metrics(clientId, params = {}) {
      return request('GET', `/api/v1/clients/${seg(clientId)}/metrics`, { query: params });
    },
    alerts(clientId, params = {}) {
      return request('GET', `/api/v1/clients/${seg(clientId)}/alerts`, { query: params });
    },
    domains(clientId, params = {}) {
      return request('GET', `/api/v1/clients/${seg(clientId)}/domains`, { query: params });
    },
    timeline(clientId, params = {}) {
      return request('GET', `/api/v1/clients/${seg(clientId)}/timeline`, { query: params });
    },
  };

  const alerts = {
    list(params = {}) {
      return request('GET', '/api/v1/alerts', { query: params });
    },
    patch(alertId, payload) {
      return request('PATCH', `/api/v1/alerts/${seg(alertId)}`, { body: payload });
    },
    feedback(alertId, payload) {
      return request('POST', `/api/v1/alerts/${seg(alertId)}/feedback`, { body: payload });
    },
  };

  const incidents = {
    list(params = {}) {
      return request('GET', '/api/v1/incidents', { query: params });
    },
    get(incidentId) {
      return request('GET', `/api/v1/incidents/${seg(incidentId)}`);
    },
    create(payload) {
      return request('POST', '/api/v1/incidents', { body: payload });
    },
    patch(incidentId, payload) {
      return request('PATCH', `/api/v1/incidents/${seg(incidentId)}`, { body: payload });
    },
    addNote(incidentId, body) {
      return request('POST', `/api/v1/incidents/${seg(incidentId)}/notes`, {
        body: typeof body === 'string' ? { body } : body,
      });
    },
  };

  const domains = {
    list(params = {}) {
      return request('GET', '/api/v1/domains', { query: params });
    },
  };

  const threatIntel = {
    feeds() {
      return request('GET', '/api/v1/feeds');
    },
    list(params = {}) {
      return request('GET', '/api/v1/threat-intel', { query: params });
    },
  };

  const lists = {
    list(params = {}) {
      return request('GET', '/api/v1/lists', { query: params });
    },
    get(listId) {
      return request('GET', `/api/v1/lists/${seg(listId)}`);
    },
    create(payload) {
      return request('POST', '/api/v1/lists', { body: payload });
    },
    stage(listId, payload) {
      return request('POST', `/api/v1/lists/${seg(listId)}/stage`, { body: payload });
    },
    activate(listId, payload) {
      return request('POST', `/api/v1/lists/${seg(listId)}/activate`, { body: payload });
    },
    retire(listId, payload) {
      return request('POST', `/api/v1/lists/${seg(listId)}/retire`, { body: payload });
    },
    archiveDraft(listId, version, payload) {
      return request('DELETE', `/api/v1/lists/${seg(listId)}/versions/${seg(version)}`, {
        body: payload,
      });
    },
    entries(listId, params = {}) {
      return request('GET', `/api/v1/lists/${seg(listId)}/entries`, { query: params });
    },
    matches(listId, params = {}) {
      return request('GET', `/api/v1/lists/${seg(listId)}/matches`, { query: params });
    },
    revisions(listId, params = {}) {
      return request('GET', `/api/v1/lists/${seg(listId)}/revisions`, { query: params });
    },
    proposeActions(listRevisionId, payload) {
      return request('POST', `/api/v1/managed-lists/${seg(listRevisionId)}/propose-actions`, {
        body: payload,
      });
    },
  };

  const dynamicLists = {
    list(params = {}) {
      return request('GET', '/api/v1/lists/dynamic', { query: params });
    },
    get(listId) {
      return request('GET', `/api/v1/lists/dynamic/${seg(listId)}`);
    },
    create(payload) {
      return request('POST', '/api/v1/lists/dynamic', { body: payload });
    },
    stageConditions(listId, payload) {
      return request('POST', `/api/v1/lists/dynamic/${seg(listId)}/conditions`, { body: payload });
    },
    getCondition(listId, version) {
      return request('GET', `/api/v1/lists/dynamic/${seg(listId)}/conditions/${seg(version)}`);
    },
    activateCondition(listId, version, payload) {
      return request(
        'POST',
        `/api/v1/lists/dynamic/${seg(listId)}/conditions/${seg(version)}/activate`,
        { body: payload }
      );
    },
    archiveCondition(listId, version, payload) {
      return request(
        'POST',
        `/api/v1/lists/dynamic/${seg(listId)}/conditions/${seg(version)}/archive`,
        { body: payload }
      );
    },
    retireCondition(listId, version, payload) {
      return request(
        'POST',
        `/api/v1/lists/dynamic/${seg(listId)}/conditions/${seg(version)}/retire`,
        { body: payload }
      );
    },
    evaluate(listId, payload) {
      return request('POST', `/api/v1/lists/dynamic/${seg(listId)}/evaluate`, { body: payload });
    },
    preview(listId, payload) {
      return request('POST', `/api/v1/lists/dynamic/${seg(listId)}/preview`, { body: payload });
    },
    membership(listId, params = {}) {
      return request('GET', `/api/v1/lists/dynamic/${seg(listId)}/membership`, { query: params });
    },
    membershipHistory(listId, params = {}) {
      return request('GET', `/api/v1/lists/dynamic/${seg(listId)}/membership/history`, {
        query: params,
      });
    },
    export(listId, params = {}) {
      return request('GET', `/api/v1/lists/dynamic/${seg(listId)}/export`, {
        query: params,
        responseType: 'text',
      });
    },
  };

  const rules = {
    schemas() {
      return request('GET', '/api/v1/rule-schemas');
    },
    list(params = {}) {
      return request('GET', '/api/v1/rules', { query: params });
    },
    create(payload) {
      return request('POST', '/api/v1/rules', { body: payload });
    },
    simulate(payload) {
      return request('POST', '/api/v1/rules/simulate', { body: payload });
    },
    versions(ruleId, params = {}) {
      return request('GET', `/api/v1/rules/${seg(ruleId)}/versions`, { query: params });
    },
    getVersion(ruleId, version) {
      return request('GET', `/api/v1/rules/${seg(ruleId)}/versions/${seg(version)}`);
    },
    updateVersion(ruleId, version, payload) {
      return request('PATCH', `/api/v1/rules/${seg(ruleId)}/versions/${seg(version)}`, {
        body: payload,
      });
    },
    archiveVersion(ruleId, version, payload) {
      return request('DELETE', `/api/v1/rules/${seg(ruleId)}/versions/${seg(version)}`, {
        body: payload,
      });
    },
    activateVersion(ruleId, version, payload) {
      return request('POST', `/api/v1/rules/${seg(ruleId)}/versions/${seg(version)}/activate`, {
        body: payload,
      });
    },
    retireVersion(ruleId, version, payload) {
      return request('POST', `/api/v1/rules/${seg(ruleId)}/versions/${seg(version)}/retire`, {
        body: payload,
      });
    },
  };

  const scoring = {
    list(params = {}) {
      return request('GET', '/api/v1/scoring/revisions', { query: params });
    },
    create(payload) {
      return request('POST', '/api/v1/scoring/revisions', { body: payload });
    },
    update(revisionId, payload) {
      return request('PATCH', `/api/v1/scoring/revisions/${seg(revisionId)}`, { body: payload });
    },
    archive(revisionId, payload) {
      return request('DELETE', `/api/v1/scoring/revisions/${seg(revisionId)}`, { body: payload });
    },
    activate(revisionId, payload) {
      return request('POST', `/api/v1/scoring/revisions/${seg(revisionId)}/activate`, {
        body: payload,
      });
    },
  };

  const settings = {
    get() {
      return request('GET', '/api/v1/settings');
    },
    patch(payload) {
      return request('PATCH', '/api/v1/settings', { body: payload });
    },
  };

  const users = {
    list(params = {}) {
      return request('GET', '/api/v1/users', { query: params });
    },
    create(payload) {
      return request('POST', '/api/v1/users', { body: payload });
    },
    update(userId, payload) {
      return request('PATCH', `/api/v1/users/${seg(userId)}`, { body: payload });
    },
  };

  const whitelist = {
    list(params = {}) {
      return request('GET', '/api/v1/whitelist', { query: params });
    },
    create(payload) {
      return request('POST', '/api/v1/whitelist', { body: payload });
    },
    revoke(entryId, payload) {
      return request('DELETE', `/api/v1/whitelist/${seg(entryId)}`, { body: payload });
    },
  };

  const actions = {
    list(params = {}) {
      return request('GET', '/api/v1/actions', { query: params });
    },
    propose(payload, idempotencyKey) {
      return request('POST', '/api/v1/actions', {
        body: payload,
        idempotencyKey: idempotencyKey || createIdempotencyKey(),
      });
    },
    approve(actionId, payload) {
      return request('POST', `/api/v1/actions/${seg(actionId)}/approve`, { body: payload });
    },
    reject(actionId, payload) {
      return request('POST', `/api/v1/actions/${seg(actionId)}/reject`, { body: payload });
    },
    rollback(actionId, payload) {
      return request('POST', `/api/v1/actions/${seg(actionId)}/rollback`, { body: payload });
    },
  };

  return {
    request,
    getBaseUrl,
    setBaseUrl,
    getMode,
    setMode,
    setDemoTransport,
    setCsrfToken,
    getCsrfToken,
    setUnauthorizedHandler,
    auth,
    system,
    events,
    clients,
    alerts,
    incidents,
    domains,
    threatIntel,
    lists,
    dynamicLists,
    rules,
    scoring,
    settings,
    users,
    whitelist,
    actions,
  };
}

export const api = createThreatSentinelClient();
export default api;
