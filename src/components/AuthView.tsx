import React, { useState } from 'react';
import { Shield, ChevronDown, ChevronUp } from 'lucide-react';
import { api } from '../api/threatSentinelApi';
import { ErrorBanner } from './UiPrimitives';

export interface SessionUser {
  user_id: string;
  username: string;
  role: 'admin' | 'operator';
  active: boolean;
}

export function AuthView({
  onAuthenticated,
}: {
  onAuthenticated: (user: SessionUser, mode: 'live' | 'demo') => void;
}) {
  const [mode, setMode] = useState<'demo' | 'live'>(api.getMode());
  const [baseUrl, setBaseUrl] = useState(api.getBaseUrl());
  const [showConfig, setShowConfig] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; code?: string } | null>(null);

  function handleModeChange(next: 'demo' | 'live') {
    setMode(next);
    api.setMode(next);
    setError(null);
  }

  async function submitLogin(user: string, pass: string, targetMode = mode) {
    setError(null);
    if (!user.trim() || !pass) {
      setError({ message: 'Enter both username and password.', code: 'validation_failed' });
      return;
    }
    setBusy(true);
    try {
      api.setMode(targetMode);
      api.setBaseUrl(baseUrl);
      const data = await api.auth.login({ username: user.trim(), password: pass });
      onAuthenticated(
        {
          user_id: data.user_id,
          username: data.username,
          role: data.role,
          active: Boolean(data.active),
        },
        targetMode
      );
    } catch (err: any) {
      setError({ message: err?.message || 'Sign-in failed.', code: err?.code });
    } finally {
      setBusy(false);
    }
  }

  function handleFormSubmit(e: React.FormEvent) {
    e.preventDefault();
    submitLogin(username, password, mode);
  }

  return (
    <div className="auth-page">
      <section className="auth-hero" aria-label="Threat-Sentinel overview">
        <div className="auth-hero-brand">
          <span className="brand-glyph" aria-hidden="true">
            <Shield size={15} />
          </span>
          <span>Threat-Sentinel</span>
        </div>

        <div className="auth-hero-copy">
          <h1 className="auth-headline">DNS threat investigation and policy console</h1>
          <p className="auth-lead">
            Unified workspace for inspecting collected DNS observations, client risk histories,
            detection alerts, correlated incidents, managed intelligence lists, rule simulations,
            and queued response actions.
          </p>
          <div className="auth-spec-list">
            <div>
              <div className="auth-spec-title">Investigation surface</div>
              <div className="auth-spec-desc">Keyset & offset event search, CSV export, client timelines</div>
            </div>
            <div>
              <div className="auth-spec-title">Policy governance</div>
              <div className="auth-spec-desc">Optimistic revisions, SHA-256 content hashes, CSRF enforcement</div>
            </div>
            <div>
              <div className="auth-spec-title">Rule simulation</div>
              <div className="auth-spec-desc">Bounded read-only simulations across safe detector kinds</div>
            </div>
            <div>
              <div className="auth-spec-title">Response queue</div>
              <div className="auth-spec-desc">Idempotent exact-domain proposals with approve and rollback flows</div>
            </div>
          </div>
        </div>

        <div className="auth-hero-foot">
          Threat-Sentinel API v0.1.0 · Session cookie authentication · Pure CSS light console
        </div>
      </section>

      <main className="auth-panel-wrap">
        <div className="auth-card">
          <div className="auth-card-header">
            <h2>Sign in to console</h2>
            <p>Authenticate with your Threat-Sentinel account or explore in sandbox mode.</p>
          </div>

          <div className="segmented" role="tablist" aria-label="Connection mode">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'demo'}
              className={`segmented-btn${mode === 'demo' ? ' active' : ''}`}
              onClick={() => handleModeChange('demo')}
              style={{ flex: 1 }}
            >
              Demo Sandbox
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'live'}
              className={`segmented-btn${mode === 'live' ? ' active' : ''}`}
              onClick={() => handleModeChange('live')}
              style={{ flex: 1 }}
            >
              Live API Server
            </button>
          </div>

          <ErrorBanner error={error} onDismiss={() => setError(null)} />

          <form className="auth-form" onSubmit={handleFormSubmit} noValidate>
            <div className="field">
              <label className="field-label" htmlFor="login-username">
                Username
              </label>
              <input
                id="login-username"
                className="input"
                type="text"
                autoComplete="username"
                placeholder={mode === 'demo' ? 'admin or operator' : 'Enter username'}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="login-password">
                Password
              </label>
              <input
                id="login-password"
                className="input"
                type="password"
                autoComplete="current-password"
                placeholder="Enter password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>

            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Signing in…' : 'Sign in'}
            </button>
          </form>

          {mode === 'live' && (
            <div className="stack-sm">
              <button
                type="button"
                className="link-btn auth-endpoint-toggle"
                onClick={() => setShowConfig((v) => !v)}
                aria-expanded={showConfig}
              >
                <span>API endpoint configuration</span>
                {showConfig ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
              </button>
              {showConfig && (
                <div className="field">
                  <label className="field-label" htmlFor="api-base-url">
                    Base URL (leave empty for same-origin proxy)
                  </label>
                  <input
                    id="api-base-url"
                    className="input mono"
                    type="url"
                    placeholder="http://127.0.0.1:8000"
                    value={baseUrl}
                    onChange={(e) => setBaseUrl(e.target.value)}
                  />
                  <span className="field-hint">
                    Uses HttpOnly session cookies with credentials included and X-CSRF-Token on mutations.
                  </span>
                </div>
              )}
            </div>
          )}

          <div className="auth-demo-box">
            <div className="field-hint">Quick sandbox access (uses in-memory Threat-Sentinel data):</div>
            <div className="auth-demo-actions">
              <button
                type="button"
                className="btn btn-secondary"
                disabled={busy}
                onClick={() => submitLogin('admin', 'DemoAdminPass123!', 'demo')}
              >
                Explore as Admin
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={busy}
                onClick={() => submitLogin('operator', 'DemoOperatorPass123!', 'demo')}
              >
                Explore as Operator
              </button>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
