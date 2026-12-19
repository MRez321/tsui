# Threat-Sentinel API Reference

**Base URL:** `http://threat-sentinel-api:8000` (inside the Docker network) or `http://127.0.0.1:8000` (host loopback when published)

**Version:** `0.1.0`

**Protocol:** HTTP/1.1 over the internal Docker network `threat-sentinel-backend`. The API container also joins `threatdns-net` so ThreatDNS can reach it directly at the service name `threat-sentinel-api`. No host port is required for ThreatDNS-to-API calls; port `127.0.0.1:8000:8000` is published only for operator/tooling access from the host.

The API is a read-mostly investigation and administration surface for Threat-Sentinel. It exposes collected DNS observations, metrics, baselines, risk scores, alerts, incidents, threat intelligence, managed lists, response actions, whitelists, users, settings, and system health. Every authenticated read and every mutation is audited atomically in PostgreSQL.

**Authentication:** All endpoints except `/health/live` and `/health/ready` require an opaque server-side session cookie (`ts_session`) obtained via `POST /api/v1/auth/login`. Mutations additionally require CSRF via the `X-CSRF-Token` header and same-origin enforcement. Role enforcement: `admin` for mutations and admin-only reads; `operator` for read-only investigation access.

---

## 1. Architecture and network placement

```
ThreatDNS (threatdns-net)
   |
   +---> threat-sentinel-api:8000   (threat-sentinel-backend + threatdns-net)
             |
             +---> threat-sentinel-postgres:5432 (threat-sentinel-backend)
```

| Container | Networks | Role |
|-----------|----------|------|
| `threat-sentinel-postgres` | `threat-sentinel-backend`, `threatdns-net` | PostgreSQL 18 database (`threat_sentinel`) |
| `threat-sentinel-engine` | `threat-sentinel-backend`, `threatdns-net` | Collection + analysis worker (no public HTTP) |
| `threat-sentinel-api` | `threat-sentinel-backend`, `threatdns-net` | FastAPI HTTP API on port 8000 |
| `threatdns` | `threatdns-net` | Existing ThreatDNS observation source |

The API container was added to `threatdns-net` so ThreatDNS can address it at `http://threat-sentinel-api:8000`. ThreatDNS never receives Threat-Sentinel credentials, and the API never calls ThreatDNS. The engine owns any external writes; the API is authenticated reads, feedback, and action requests only.

---

## 2. Conventions

- All request and response bodies are JSON.
- Timestamps are ISO-8601 UTC with a trailing `Z` (e.g. `2026-12-13T10:15:30Z`).
- UUIDs are lowercase canonical form.
- List endpoints use stable filter-bound keyset cursors (`next_cursor`) unless noted otherwise. Cursors bind the applied filters; presenting a cursor with different filters returns `400 invalid_cursor`.
- Page `limit` defaults to 50 and is bounded at 200.
- Empty results return `"items": []` with no cursor — never `null`.
- Errors use a consistent envelope: `{"error": {"code": "<code>", "message": "<message>", "request_id": "<uuid>"}}`.
- Validation failures return HTTP 422 with `{"error": {"code": "validation_failed", "fields": [...]}}`.

---

## 3. Authentication and session

### 3.1 Session lifecycle

| Endpoint | Method | Auth | CSRF | Description |
|----------|--------|------|------|-------------|
| `/api/v1/auth/login` | POST | none | `X-Login-CSRF` header | Create an opaque session; returns the principal |
| `/api/v1/auth/logout` | POST | session cookie | `X-CSRF-Token` header | Revoke the current session |
| `/api/v1/auth/session` | GET | session cookie | none | Return the current principal and role |

### 3.2 Login — `POST /api/v1/auth/login`

**Request body:**

```json
{
  "username": "operator",
  "password": "CorrectHorseBatteryStaple123"
}
```

**Response (200):**

```json
{
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "operator",
  "role": "operator",
  "active": true,
  "csrf_token": "opaque-csrf-value"
}
```

The `ts_session` cookie is set `HttpOnly`, `SameSite=Lax`, and `secure` in production. The client must echo the `csrf_token` in the `X-CSRF-Token` header on every subsequent mutation. A `ts_login_csrf` cookie is issued on GET responses for same-origin CSRF binding.

**Example (cURL):**

```bash
curl -X POST http://threat-sentinel-api:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -H "X-Login-CSRF: <login-csrf-token>" \
  -d '{"username":"operator","password":"CorrectHorseBatteryStaple123"}' \
  -c cookies.txt
```

### 3.3 Current session — `GET /api/v1/auth/session`

**Response (200):**

```json
{
  "user_id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "operator",
  "role": "operator",
  "active": true
}
```

Returns `401` when no valid session exists.

### 3.4 Logout — `POST /api/v1/auth/logout`

**Headers:** `X-CSRF-Token: <csrf-token>`, Cookie: `ts_session=<session>`

**Response (204):** No content. The session is revoked server-side.

### 3.5 Security model

- **Roles:** `admin` (mutations, admin-only reads) and `operator` (read-only investigation).
- **CSRF:** Required on every mutation. Same-origin is enforced via the `Origin` header.
- **Rate limits:** Process-local sliding windows for login and user mutations (single API worker).
- **Secrets:** Never echoed in responses. Settings responses exclude auth, source, and response controls.
- **Engine isolation:** Engine database credentials cannot read auth tables.

---

## 4. Endpoints by resource

### 4.1 System health — `GET /api/v1/system/health`

**Auth:** Any authenticated principal.

**Response (200):**

```json
{
  "status": "ok",
  "engine_seen_at": "2026-12-13T10:15:30Z",
  "component_status": {"database": "ok"},
  "jobs": [
    {
      "source_id": "550e8400-e29b-41d4-a716-446655440000",
      "job_name": "collect",
      "status": "ok",
      "seen_at": "2026-12-13T10:15:00Z",
      "last_success_at": "2026-12-13T10:15:00Z",
      "complete_through": null,
      "error_code": null
    },
    {
      "source_id": "550e8400-e29b-41d4-a716-446655440000",
      "job_name": "analysis",
      "status": "ok",
      "seen_at": "2026-12-13T10:14:30Z",
      "last_success_at": "2026-12-13T10:14:30Z",
      "complete_through": "2026-12-13T10:00:00Z",
      "error_code": null
    }
  ],
  "source_freshness": [
    {
      "source_id": "550e8400-e29b-41d4-a716-446655440000",
      "name": "threatdns",
      "complete_through": "2026-12-13T10:00:00Z",
      "committed_at": "2026-12-13T10:05:00Z"
    }
  ],
  "known_gaps": 0,
  "active_config_revision": 3,
  "analysis": [
    {
      "source_id": "550e8400-e29b-41d4-a716-446655440000",
      "seen_at": "2026-12-13T10:14:30Z",
      "last_success_at": "2026-12-13T10:14:30Z",
      "watermark": "2026-12-13T10:00:00Z",
      "status": "ok",
      "error_code": null,
      "per_stage": [
        {"name":"discovery","watermark":"2026-12-13T10:00:00Z","last_failure":null,"backlog":0,"error_code":null,"freshness_seconds":900},
        {"name":"metrics","watermark":"2026-12-13T10:00:00Z","last_failure":null,"backlog":0,"error_code":null,"freshness_seconds":900},
        {"name":"signals","watermark":"2026-12-13T10:00:00Z","last_failure":null,"backlog":0,"error_code":null,"freshness_seconds":900},
        {"name":"alerts","watermark":"2026-12-13T10:00:00Z","last_failure":null,"backlog":0,"error_code":null,"freshness_seconds":900},
        {"name":"scores","watermark":"2026-12-13T10:00:00Z","last_failure":null,"backlog":0,"error_code":null,"freshness_seconds":900},
        {"name":"correlation","watermark":"2026-12-13T10:00:00Z","last_failure":null,"backlog":0,"error_code":null,"freshness_seconds":900},
        {"name":"checkpoint","watermark":"2026-12-13T10:00:00Z","last_failure":null,"backlog":0,"error_code":null,"freshness_seconds":900}
      ]
    }
  ]
}
```

This is the primary readiness/connectivity endpoint. ThreatDNS pages and operators use it to confirm PostgreSQL, engine, and (via the UI) ThreatDNS connectivity.

### 4.2 Global event search — `GET /api/v1/events`

**Auth:** Any authenticated principal.

**Query parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `cursor` | string | none | Opaque keyset cursor from a previous page |
| `limit` | integer | 50 | Page size, 1–200 |
| `sort` | string | `query_time` | Allowlisted: `query_time`, `event_key`, `domain`, `client_ip`, `type`, `status`, `reply`, `risk_score` |
| `direction` | string | `desc` | `asc` or `desc` |
| `from_time` | ISO-8601 | now − 24 h | Window start (inclusive) |
| `until_time` | ISO-8601 | now | Window end (exclusive); max 30 days span |
| `source_id` | UUID | none | Filter by source |
| `client_id` | UUID | none | Filter by client |
| `domain` | string | none | Exact domain match |
| `domain_prefix` | string | none | Domain prefix match |
| `type` | string | none | Query type (A, AAAA, TXT, …) |
| `status` | string | none | Query status (NOERROR, NXDOMAIN, …) |
| `reply` | string | none | Reply code |
| `risk_min` | number | none | Minimum risk score |

**Response (200):**

```json
{
  "items": [
    {
      "event_key": "a1b2c3d4…",
      "query_time": "2026-12-13T10:15:30.123456Z",
      "source_id": "550e8400-e29b-41d4-a716-446655440000",
      "client_ip": "192.0.2.10",
      "domain": "example.test",
      "type": "A",
      "status": "NOERROR",
      "reply": "192.0.2.100",
      "processing_ms": 4,
      "risk_score": 0
    }
  ],
  "next_cursor": "eyJzY29wZSI6Imdsb2JhbC1ldmVudHMiLCJmaWx0ZXJzIjp7fSwicG9zaXRpb24iOnsic29ydCI6MTcxNDU2NTY5MC4xMjM0NTYsImV2ZW50X2tleSI6ImEyYjJjM2Q0In19"
}
```

**Example (cURL):**

```bash
curl -G http://threat-sentinel-api:8000/api/v1/events \
  -H "Cookie: ts_session=<session>" \
  --data-urlencode "limit=100" \
  --data-urlencode "domain_prefix=malicious" \
  --data-urlencode "risk_min=250"
```

**Time bounds:** `until_time - from_time` must be ≤ 30 days; otherwise `400 invalid_time_range`.

### 4.3 Event export — `GET /api/v1/events/export`

**Auth:** Any authenticated principal.

Same filter model as `/api/v1/events`. Returns CSV with formula-injection protection. Bounded to 100,000 rows / 10 MB.

**Response (200):** `text/csv` body with header row:

```
event_key,query_time,source_id,client_ip,domain,type,status,reply,processing_ms,risk_score
```

**Example:**

```bash
curl -G http://threat-sentinel-api:8000/api/v1/events/export \
  -H "Cookie: ts_session=<session>" \
  --data-urlencode "from_time=2026-12-01T00:00:00Z" \
  --data-urlencode "until_time=2026-12-13T00:00:00Z" \
  -o events.csv
```

### 4.4 Numbered pages — `GET /api/v1/events/page` and `GET /api/v1/events/count`

**Auth:** Any authenticated principal.

`GET /api/v1/events/page` returns numbered OFFSET pagination: `page` (≥1), `page_size` ∈ {25, 50, 100, 200}, with `has_previous`/`has_next`. `GET /api/v1/events/count` returns `{"total_items": N}` for identical filters/window.

**Example:**

```bash
curl -G http://threat-sentinel-api:8000/api/v1/events/page \
  -H "Cookie: ts_session=<session>" \
  --data-urlencode "page=2" \
  --data-urlencode "page_size=50"
```

### 4.5 Clients inventory — `GET /api/v1/clients`

**Auth:** Any authenticated principal.

**Query parameters:** `cursor`, `limit` (1–200), plus optional filters: `hostname`, `last_seen_from`, `last_seen_until`, `score_band`, `alert_state` (open/closed/none), `baseline_readiness` (ready/insufficient), `collection_health` (healthy/stale/error/unknown).

**Response (200):**

```json
{
  "items": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "source_id": "550e8400-e29b-41d4-a716-446655440001",
      "ip": "192.0.2.10",
      "hostname": "client-10.local",
      "first_seen": "2026-12-01T08:00:00Z",
      "last_seen": "2026-12-13T10:15:00Z",
      "score": 320,
      "confidence": 0.85,
      "alert_state": "open",
      "baseline_readiness": "ready",
      "collection_health": "healthy",
      "gap_count": 0
    }
  ],
  "next_cursor": "…"
}
```

### 4.6 Client detail — `GET /api/v1/clients/{client_id}`

**Auth:** Any authenticated principal.

**Response (200):** Full client record including score, confidence, baseline readiness, collection health, gap count, and time range.

### 4.7 Client summary — `GET /api/v1/clients/{client_id}/summary`

**Auth:** Any authenticated principal.

**Response (200):**

```json
{
  "client_id": "550e8400-e29b-41d4-a716-446655440000",
  "score": 320,
  "confidence": 0.85,
  "baseline_readiness": "ready",
  "collection_health": "healthy",
  "gap_count": 0,
  "time_range": {"from": "2026-12-01T00:00:00Z", "until": "2026-12-13T00:00:00Z"}
}
```

### 4.8 Client sub-resources

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/v1/clients/{client_id}/events` | GET | any | Bounded keyset page of the client's DNS events |
| `/api/v1/clients/{client_id}/risk` | GET | any | Risk-score history for the client |
| `/api/v1/clients/{client_id}/metrics` | GET | any | Bounded-window per-client metrics |
| `/api/v1/clients/{client_id}/alerts` | GET | any | Alerts for the client |
| `/api/v1/clients/{client_id}/domains` | GET | any | Ranked domain activity with reply/type breakdowns |
| `/api/v1/clients/{client_id}/timeline` | GET | any | Unified events/alerts timeline with observed/inferred provenance |

Each accepts `cursor`/`limit` and time-window bounds where applicable.

### 4.9 Alerts — `GET /api/v1/alerts`, `PATCH /api/v1/alerts/{alert_id}`, `POST /api/v1/alerts/{alert_id}/feedback`

**Auth:** Reads for any principal; mutations require `admin` (status/reason changes) and CSRF; feedback (`true_positive`/`false_positive`/`benign`/`needs_investigation`) is open to any authenticated principal with CSRF.

**List response:**

```json
{
  "items": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "source_id": "…",
      "client_id": "…",
      "rule_id": "burst",
      "rule_version": 1,
      "severity": "high",
      "status": "open",
      "created_at": "2026-12-13T10:15:00Z",
      "score": 280
    }
  ],
  "next_cursor": "…"
}
```

**Patch body:**

```json
{
  "status": "closed",
  "reason": "Investigated, benign",
  "revision": 1
}
```

**Feedback body:**

```json
{
  "label": "false_positive",
  "reason": "Known internal domain"
}
```

### 4.10 Incidents — `GET /api/v1/incidents`, `POST /api/v1/incidents`, `GET/PATCH /api/v1/incidents/{incident_id}`, `POST /api/v1/incidents/{incident_id}/notes`

**Auth:** Reads for any principal; create/patch/notes require `admin` and CSRF.

**Create body:**

```json
{
  "title": "Suspicious DGA activity on client 192.0.2.10",
  "severity": "high",
  "alert_ids": ["550e8400-e29b-41d4-a716-446655440000"]
}
```

**Detail response** includes observed alerts, inferred correlation entries, analyst feedback, and notes with explicit provenance (observed/inferred/analyst) and rule versions.

### 4.11 Domains — `GET /api/v1/domains`

**Auth:** Any authenticated principal.

**Query:** `name` (exact or prefix), `cursor`, `limit` (1–200).

**Response:**

```json
{
  "items": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "name": "example.test",
      "registrable_domain": "example.test",
      "suffix": "test",
      "is_reverse": false,
      "first_seen": "2026-12-01T00:00:00Z",
      "last_seen": "2026-12-13T00:00:00Z"
    }
  ],
  "next_cursor": "…"
}
```

### 4.12 Threat intelligence — `GET /api/v1/feeds`, `GET /api/v1/threat-intel`

**Auth:** Any authenticated principal.

`GET /api/v1/feeds` returns feed runs (status, snapshot hash, counts, error category). `GET /api/v1/threat-intel` returns indicators with optional filters `feed_id`, `kind`, `value`, cursor pagination.

**Example:**

```json
{
  "items": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "feed_id": "…",
      "kind": "domain",
      "value": "malicious.test",
      "trust": 0.9,
      "severity": "high",
      "expires_at": "2027-12-13T00:00:00Z",
      "revoked": false
    }
  ],
  "next_cursor": "…"
}
```

### 4.13 Managed intelligence lists — `GET/POST /api/v1/lists`, lifecycle, entries, matches

**Auth:** Reads for any principal; mutations `admin`-only with CSRF, reason, and optimistic content-hash.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/lists` | GET | Inventory with name/state filters, cursor pagination |
| `/api/v1/lists` | POST | Create a draft list |
| `/api/v1/lists/{id}` | GET | List detail |
| `/api/v1/lists/{id}/stage` | POST | Bounded TXT/CSV staging (2 MB / 50k rows / 5% invalid) with preview |
| `/api/v1/lists/{id}/activate` | POST | Atomic activation (optimistic hash) |
| `/api/v1/lists/{id}/retire` | POST | Retire |
| `/api/v1/lists/{id}/versions/{version}` | DELETE | Archive a draft |
| `/api/v1/lists/{id}/entries` | GET | Entries |
| `/api/v1/lists/{id}/matches` | GET | Domain match summary |
| `/api/v1/lists/{id}/revisions` | GET | Version history |

IP entries are stored but do not currently affect scoring (domain-only signal within the 250 same-family maximum).

**Create body:**

```json
{
  "name": "custom-blocklist",
  "source_provenance": "admin upload",
  "source_url": "https://example.org/list.txt",
  "reason": "Curated malicious domains"
}
```

### 4.14 Dynamic client lists — `GET/POST /api/v1/lists/dynamic`, conditions, evaluate, preview, membership

**Auth:** Reads for any principal; mutations `admin`-only with CSRF.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/lists/dynamic` | GET | Dynamic list definitions inventory |
| `/api/v1/lists/dynamic` | POST | Create a dynamic list definition |
| `/api/v1/lists/dynamic/{id}` | GET | Definition detail |
| `/api/v1/lists/dynamic/{id}/conditions` | POST | Add a condition revision |
| `/api/v1/lists/dynamic/{id}/conditions/{version}` | GET | Condition revision detail |
| `/api/v1/lists/dynamic/{id}/conditions/{version}/activate` | POST | Activate a condition revision |
| `/api/v1/lists/dynamic/{id}/conditions/{version}/retire` | POST | Retire |
| `/api/v1/lists/dynamic/{id}/conditions/{version}/archive` | POST | Archive |
| `/api/v1/lists/dynamic/{id}/evaluate` | POST | Evaluate membership against current data |
| `/api/v1/lists/dynamic/{id}/preview` | POST | Read-only preview of membership |
| `/api/v1/lists/dynamic/{id}/membership` | GET | Current membership |
| `/api/v1/lists/dynamic/{id}/membership/history` | GET | Membership history |
| `/api/v1/lists/dynamic/{id}/export` | GET | Bounded TXT/CSV export |

**Predicates:** `score_threshold`, `alert_state`, `list_match`, `pattern_signal`, `whitelist_presence`, `exact_domain`, `domain_subtree`, `domain_regex`, `query_type`, `query_status`, `rule_match`. Max 20 predicates, max 10080-minute lookback, max 1000 threshold.

**Example evaluate request:**

```json
{
  "conditions": {"all": [{"predicate": "score_threshold", "threshold": 250}]}
}
```

### 4.15 Rules — `GET /api/v1/rule-schemas`, `GET/POST/PATCH/DELETE /api/v1/rules/{id}/versions/{*}`, activate/retire, simulate

**Auth:** Reads for any principal; mutations `admin`-only with CSRF, reason, expected revision/hash.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/rule-schemas` | GET | Supported detector schemas |
| `/api/v1/rules` | GET | Rule catalog with cursor pagination |
| `/api/v1/rules` | POST | Create a draft rule |
| `/api/v1/rules/{rule_id}/versions` | GET | Version history |
| `/api/v1/rules/{rule_id}/versions/{version}` | GET | Specific version |
| `/api/v1/rules/{rule_id}/versions/{version}` | PATCH | Edit draft (expected_revision + reason) |
| `/api/v1/rules/{rule_id}/versions/{version}` | DELETE | Archive draft |
| `/api/v1/rules/{rule_id}/versions/{version}/activate` | POST | Activate |
| `/api/v1/rules/{rule_id}/versions/{version}/retire` | POST | Retire |
| `/api/v1/rules/simulate` | POST | Read-only bounded simulation (1 source, ≤31 days, ≤1000 windows) |

**Supported detector kinds:** `burst`, `NXDOMAIN`, `DGA lexical`, `tunnelling`, `beaconing`, `exact-domain IOC`, `safe domain pattern`. Arbitrary code, SQL, or expressions fail closed.

**Simulate body:**

```json
{
  "rule_id": "dga-lexical-1",
  "source_id": "550e8400-e29b-41d4-a716-446655440000",
  "from_time": "2026-12-01T00:00:00Z",
  "until_time": "2026-12-13T00:00:00Z",
  "client_id": "550e8400-e29b-41d4-a716-446655440001"
}
```

### 4.16 Scoring — `GET/POST/PATCH/DELETE /api/v1/scoring/revisions/{*}`, activate

**Auth:** Reads for any principal; mutations `admin`-only with CSRF, reason, expected hash.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/scoring/revisions` | GET | Scoring revision history |
| `/api/v1/scoring/revisions` | POST | Create a draft scoring revision |
| `/api/v1/scoring/revisions/{id}` | PATCH | Update (expected_hash + reason) |
| `/api/v1/scoring/revisions/{id}` | DELETE | Archive |
| `/api/v1/scoring/revisions/{id}/activate` | POST | Activate |

Family weights total 1000; same-family signals use decayed maximum; unavailable families are not rescaled; confidence requires independent supported evidence.

### 4.17 Settings — `GET /api/v1/settings`, `PATCH /api/v1/settings`

**Auth:** Reads for any principal; patch `admin`-only with CSRF, reason, revision.

**GET response (redacted):**

```json
{
  "settings": {"baseline.days": 7, "baseline.minimum_complete_days": 3, "baseline.minimum_events": 100},
  "revision": 3,
  "active": true
}
```

Only `baseline.days`, `baseline.minimum_complete_days`, and `baseline.minimum_events` are editable. Secrets, source, auth, and response controls are excluded.

**Patch body:**

```json
{
  "changes": {"baseline.days": 14},
  "revision": 3,
  "reason": "Extend baseline window for seasonal patterns"
}
```

### 4.18 Users — `GET/POST /api/v1/users`, `PATCH /api/v1/users/{user_id}`

**Auth:** `admin`-only with CSRF.

**Create body:**

```json
{
  "username": "analyst",
  "password": "CorrectHorseBatteryStaple123",
  "role": "operator"
}
```

### 4.19 Whitelist — `GET/POST /api/v1/whitelist`, `DELETE /api/v1/whitelist/{entry_id}`

**Auth:** Reads for any principal; mutations `admin`-only with CSRF.

**Create body:**

```json
{
  "kind": "domain",
  "scope": "exact",
  "value": "internal.test",
  "purpose": "known-benign",
  "owner": "ops-team",
  "source_id": "550e8400-e29b-41d4-a716-446655440000",
  "expires_at": "2027-12-13T00:00:00Z"
}
```

### 4.20 Response actions — `GET/POST /api/v1/actions`, approve/reject/rollback

**Auth:** Reads for any principal; propose/decision `admin`-only with CSRF and idempotency key.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/actions` | GET | Action inventory with state filter |
| `/api/v1/actions` | POST | Propose an action (queued only; engine executes) |
| `/api/v1/actions/{id}/approve` | POST | Approve (revision + reason) |
| `/api/v1/actions/{id}/reject` | POST | Reject |
| `/api/v1/actions/{id}/rollback` | POST | Rollback |

**Propose body:**

```json
{
  "source_id": "550e8400-e29b-41d4-a716-446655440000",
  "kind": "domain",
  "target": "malicious.test",
  "evidence_refs": ["alert-550e8400"],
  "ttl_seconds": 3600,
  "reason": "Confirmed IOC from threat feed"
}
```

Response actions are DNS-only, exact-domain, and queued. The engine executes them under leases/fencing; production activation is gated separately (Q-005/Q-014). The API never writes to ThreatDNS.

### 4.21 Managed-list action proposals — `POST /api/v1/managed-lists/{list_revision_id}/propose-actions`

**Auth:** `admin`-only with CSRF.

Converts eligible immutable managed-list domain snapshots into reviewable, idempotent response-action proposals through the existing queue. Fail-closed per-domain eligibility evaluation.

**Body:**

```json
{
  "list_revision_id": "550e8400-e29b-41d4-a716-446655440000",
  "reason": "Propose blocks for active high-trust list revision",
  "ttl_seconds": 3600
}
```

---

## 5. Health endpoints (no auth)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health/live` | GET | Liveness probe; always `{"live": true}` |
| `/health/ready` | GET | Readiness probe; `{"ready": true}` when PostgreSQL is reachable, else 503 |

These are used by Docker Compose healthchecks and load balancers. They return JSON 404 behavior for unknown paths with traversal protection.

---

## 6. Error reference

| Code | HTTP | Meaning |
|------|------|---------|
| `validation_failed` | 422 | Request body/query validation failed; `fields` lists violations |
| `invalid_cursor` | 400 | Cursor invalid or bound to different filters |
| `invalid_time_range` | 400 | Time window exceeds 30 days or malformed |
| `revision_conflict` | 409 | Stale revision on mutation |
| `csrf_denied` | 403 | CSRF token missing or invalid |
| `origin_denied` | 403 | Cross-origin request not permitted |
| `not_found` | 404 | Resource does not exist |
| `database_unavailable` | 503 | PostgreSQL operation failed |
| `request_denied` | 401/403 | Authentication or authorization failure |

---

## 7. Using the API from ThreatDNS

ThreatDNS reaches Threat-Sentinel at `http://threat-sentinel-api:8000` over the shared `threatdns-net` Docker network (see section 1). No host port publish and no ThreatDNS credentials are required.

### 7.1 What ThreatDNS can read

ThreatDNS (or an operator acting on ThreatDNS data) can authenticate and query:

- **`GET /api/v1/system/health`** — confirm the API and PostgreSQL are reachable before depending on Threat-Sentinel data.
- **`GET /api/v1/events` / `/api/v1/events/page` / `/api/v1/events/export`** — pull collected DNS observations with filters by client, domain, type, status, risk score, and bounded time windows.
- **`GET /api/v1/clients/{id}/summary`** — current risk score, confidence, baseline readiness, collection health, and gap count for a ThreatDNS-observed client IP.
- **`GET /api/v1/clients/{id}/timeline`** — unified events/alerts timeline for investigation.
- **`GET /api/v1/alerts` / `GET /api/v1/clients/{id}/alerts`** — active alerts raised by Threat-Sentinel detectors.
- **`GET /api/v1/threat-intel`** — active threat-intelligence indicators that may explain a score.
- **`GET /api/v1/feeds`** — feed run status and freshness.

### 7.2 What ThreatDNS must not do

Per the security contract:

- The API **must not** receive ThreatDNS credentials or a direct ThreatDNS network path for writes.
- The API **never calls ThreatDNS**. All data flows ThreatDNS → engine → PostgreSQL → API.
- ThreatDNS-triggered DNS policy mutations (blocks, allowlists, client policy) are **not** available through this API. They go through the engine response worker under separate authorization (response actions queue, approved-domain and client-policy paths).
- Anonymous health endpoints stay minimal; authenticated reads and every mutation follow the API/security contract.

### 7.3 Example: ThreatDNS operator checks a client's risk

```bash
# 1. Login as operator
curl -X POST http://threat-sentinel-api:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -H "X-Login-CSRF: <login-csrf>" \
  -d '{"username":"operator","password":"<password>"}' \
  -c cookies.txt

# 2. Look up a ThreatDNS client by IP via the clients inventory
curl -G "http://threat-sentinel-api:8000/api/v1/clients" \
  -H "Cookie: ts_session=$(cat session.txt)" \
  --data-urlencode "hostname=192.0.2.10"

# 3. Pull the client's summary (score, confidence, health)
curl -G "http://threat-sentinel-api:8000/api/v1/clients/<client-id>/summary" \
  -H "Cookie: ts_session=$(cat session.txt)"

# 4. Pull recent events for that client
curl -G "http://threat-sentinel-api:8000/api/v1/clients/<client-id>/events" \
  -H "Cookie: ts_session=$(cat session.txt)" \
  --data-urlencode "limit=100"

# 5. Check active alerts
curl -G "http://threat-sentinel-api:8000/api/v1/clients/<client-id>/alerts" \
  -H "Cookie: ts_session=$(cat session.txt)"
```

### 7.4 Example: Export all high-risk events for the last 7 days

```bash
curl -G "http://threat-sentinel-api:8000/api/v1/events/export" \
  -H "Cookie: ts_session=$(cat session.txt)" \
  --data-urlencode "from_time=2026-12-06T00:00:00Z" \
  --data-urlencode "until_time=2026-12-13T00:00:00Z" \
  --data-urlencode "risk_min=250" \
  -o high-risk-events.csv
```

---

## 8. OpenAPI and generated client

The machine-readable contract is at `docs/api/openapi.json` (exported deterministically by `scripts/checks/export_openapi.py`). A generated TypeScript client lives in `ui/` and is kept in drift-checked sync via `npm --prefix ui run check:api`. The route inventory is at `docs/api/route-inventory.json` (64 routes).

CI runs `export_openapi.py --check` to fail on contract drift. When the API changes, regenerate with:

```bash
python scripts/checks/export_openapi.py
npm --prefix ui run check:api
```

---

## 9. Docker Compose networking (summary)

The API and PostgreSQL containers now belong to both `threat-sentinel-backend` and `threatdns-net`:

- `threat-sentinel-postgres` — reachable by the engine and API at `threat-sentinel-postgres:5432`; also addressable from ThreatDNS's network if an operator ever needs direct read access (not used by ThreatDNS by default).
- `threat-sentinel-api` — reachable by ThreatDNS at `threat-sentinel-api:8000`; host loopback `127.0.0.1:8000` for tooling.

No new ports are opened to the host beyond the existing `127.0.0.1:8000:8000`. ThreatDNS-to-API traffic stays internal to Docker.

---

## 10. Limitations and gates

- Live deployment TLS/proxy and API-to-ThreatDNS egress denial are **UNVERIFIED** (Q-005). Do not enable production writes based on this document alone.
- The API does not perform DNS policy mutation. Response actions are queued and executed by the engine under separate authorization.
- Automatic IOC response and managed-list automatic response remain `NOT_ENABLED` / `BLOCKED` (Q-006, Q-017).
- Full Python regression requires the isolated PostgreSQL test fixture (port 55432 unavailable in this Windows Docker Desktop sandbox; SQL verified against PostgreSQL 18 on loopback port 5432).
