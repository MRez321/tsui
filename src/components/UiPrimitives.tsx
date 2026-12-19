import React, { useEffect } from 'react';
import { X, AlertCircle, Info, AlertTriangle } from 'lucide-react';
import { formatLabel, getScoreTone, getSemanticTone } from '../utils/formatters';

export interface ToastMessage {
  id: string;
  tone: 'ok' | 'error';
  title: string;
  description?: string;
}

export function StateText({ value, label }: { value?: string | null; label?: string }) {
  const tone = getSemanticTone(value);
  return <span className={`state-text tone-${tone}`}>{label || formatLabel(value)}</span>;
}

export function ScoreBar({ score }: { score?: number | null }) {
  const num = Number(score ?? 0);
  const pct = Math.max(0, Math.min(100, (num / 1000) * 100));
  const tone = getScoreTone(num);
  return (
    <div className="score-bar-wrap">
      <div className="score-track" aria-hidden="true">
        <div className={`score-fill ${tone}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="mono tabular">{score ?? '—'}</span>
    </div>
  );
}

export function ErrorBanner({
  error,
  onRetry,
  onDismiss,
}: {
  error: { message: string; code?: string; requestId?: string | null } | string | null;
  onRetry?: () => void;
  onDismiss?: () => void;
}) {
  if (!error) return null;
  const msg = typeof error === 'string' ? error : error.message;
  const code = typeof error === 'object' && error.code ? error.code : null;
  const reqId = typeof error === 'object' && error.requestId ? error.requestId : null;
  return (
    <div className="banner banner-error" role="alert">
      <div className="banner-content">
        <AlertCircle size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: 2 }} />
        <div>
          <strong>{msg}</strong>
          {(code || reqId) && (
            <div className="meta-line" style={{ marginTop: 2, color: 'inherit', opacity: 0.85 }}>
              {code && <span className="mono">{code}</span>}
              {code && reqId && <span className="meta-sep">·</span>}
              {reqId && <span className="mono">ref {reqId}</span>}
            </div>
          )}
        </div>
      </div>
      <div className="row-actions">
        {onRetry && (
          <button type="button" className="btn btn-secondary btn-sm" onClick={onRetry}>
            Retry
          </button>
        )}
        {onDismiss && (
          <button type="button" className="icon-btn" onClick={onDismiss} aria-label="Dismiss error">
            <X size={16} />
          </button>
        )}
      </div>
    </div>
  );
}

export function InfoBanner({
  tone = 'info',
  children,
}: {
  tone?: 'info' | 'warn';
  children: React.ReactNode;
}) {
  const Icon = tone === 'warn' ? AlertTriangle : Info;
  return (
    <div className={`banner banner-${tone}`} role="status">
      <div className="banner-content">
        <Icon size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: 2 }} />
        <div>{children}</div>
      </div>
    </div>
  );
}

export function LoadingRows({ rows = 5 }: { rows?: number }) {
  return (
    <div className="skeleton-list" aria-busy="true" aria-label="Loading data">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton-row" />
      ))}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="empty-state">
      <h3 className="empty-title">{title}</h3>
      <p className="empty-desc">{description}</p>
      {action}
    </div>
  );
}

export function Modal({
  title,
  subtitle,
  wide = false,
  onClose,
  footer,
  children,
}: {
  title: string;
  subtitle?: string;
  wide?: boolean;
  onClose: () => void;
  footer?: React.ReactNode;
  children: React.ReactNode;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label={title} onClick={onClose}>
      <div className={`modal-card${wide ? ' wide' : ''}`} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h2 className="modal-title">{title}</h2>
            {subtitle && <p className="panel-description">{subtitle}</p>}
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close dialog">
            <X size={18} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-footer">{footer}</div>}
      </div>
    </div>
  );
}

export function Drawer({
  title,
  subtitle,
  onClose,
  children,
}: {
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: React.ReactNode;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <div className="drawer-backdrop" role="dialog" aria-modal="true" aria-label={title} onClick={onClose}>
      <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
        <div className="drawer-header">
          <div style={{ minWidth: 0 }}>
            <h2 className="modal-title truncate">{title}</h2>
            {subtitle && <p className="panel-description mono">{subtitle}</p>}
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close drawer">
            <X size={18} />
          </button>
        </div>
        <div className="drawer-body">{children}</div>
      </div>
    </div>
  );
}

export function ToastStack({
  toasts,
  onDismiss,
}: {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
}) {
  if (!toasts.length) return null;
  return (
    <div className="toast-stack" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast toast-${t.tone}`}>
          <div>
            <div className="toast-title">{t.title}</div>
            {t.description && <div className="toast-desc">{t.description}</div>}
          </div>
          <button type="button" className="icon-btn" onClick={() => onDismiss(t.id)} aria-label="Dismiss notification">
            <X size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}

export function RiskLineChart({
  points,
  ariaLabel = 'Risk score history chart',
}: {
  points: Array<{ timestamp: string; score: number }>;
  ariaLabel?: string;
}) {
  if (!points.length) {
    return <EmptyState title="No risk history" description="Risk evaluations will appear here once analysis completes." />;
  }
  const width = 640;
  const height = 200;
  const padL = 44;
  const padR = 28;
  const padT = 16;
  const padB = 30;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxY = Math.max(100, Math.ceil(Math.max(...points.map((p) => p.score)) / 100) * 100);

  const coords = points.map((p, idx) => {
    const x = padL + (points.length === 1 ? plotW / 2 : (idx / (points.length - 1)) * plotW);
    const y = padT + plotH - (p.score / maxY) * plotH;
    return { x, y, p };
  });

  const linePath = coords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
  const areaPath = `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

  return (
    <div className="chart-box">
      <svg viewBox={`0 0 ${width} ${height}`} className="chart-svg" role="img" aria-label={ariaLabel}>
        {[0, 0.25, 0.5, 0.75, 1].map((t) => {
          const y = padT + plotH * (1 - t);
          return (
            <g key={t}>
              <line x1={padL} x2={width - padR} y1={y} y2={y} stroke="#e7ebf2" strokeWidth="1" />
              <text x={padL - 8} y={y + 4} textAnchor="end" fontSize="11" fill="#667085" fontFamily="IBM Plex Mono, monospace">
                {Math.round(maxY * t)}
              </text>
            </g>
          );
        })}
        <path d={areaPath} fill="rgba(29, 78, 216, 0.08)" />
        <path d={linePath} fill="none" stroke="#1d4ed8" strokeWidth="2.2" strokeLinejoin="round" strokeLinecap="round" />
        {coords.map((c, i) => (
          <circle key={i} cx={c.x} cy={c.y} r="3.2" fill="#ffffff" stroke="#1d4ed8" strokeWidth="2">
            <title>{`${c.p.timestamp}: score ${c.p.score}`}</title>
          </circle>
        ))}
        {(() => {
          const indices = Array.from(new Set([0, Math.floor(coords.length / 2), coords.length - 1])).sort((a, b) => a - b);
          return indices.map((idx) => {
            const c = coords[idx];
            const anchor = idx === 0 ? 'start' : idx === coords.length - 1 ? 'end' : 'middle';
            return (
              <text key={idx} x={c.x} y={height - 8} textAnchor={anchor} fontSize="10.5" fill="#667085" fontFamily="IBM Plex Mono, monospace">
                {c.p.timestamp.slice(11, 16)}Z
              </text>
            );
          });
        })()}
      </svg>
    </div>
  );
}

export function BarDistributionChart({
  data,
  ariaLabel = 'Distribution bar chart',
}: {
  data: Array<{ label: string; value: number; color?: string }>;
  ariaLabel?: string;
}) {
  const maxVal = Math.max(1, ...data.map((d) => d.value));
  const width = 520;
  const height = 180;
  const padL = 32;
  const padR = 16;
  const padT = 18;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const slotW = plotW / Math.max(1, data.length);
  const barW = Math.min(54, slotW * 0.56);

  return (
    <div className="chart-box">
      <svg viewBox={`0 0 ${width} ${height}`} className="chart-svg" role="img" aria-label={ariaLabel}>
        <line x1={padL} x2={width - padR} y1={padT + plotH} y2={padT + plotH} stroke="#d8dee9" strokeWidth="1" />
        {data.map((d, i) => {
          const barH = (d.value / maxVal) * plotH;
          const x = padL + i * slotW + (slotW - barW) / 2;
          const y = padT + plotH - barH;
          return (
            <g key={d.label}>
              {d.value > 0 && (
                <rect x={x} y={y} width={barW} height={Math.max(2, barH)} rx="4" fill={d.color || '#1d4ed8'} />
              )}
              <text x={x + barW / 2} y={Math.max(12, y - 5)} textAnchor="middle" fontSize="11.5" fontWeight="600" fill={d.value > 0 ? '#101828' : '#98a2b3'} fontFamily="IBM Plex Mono, monospace">
                {d.value}
              </text>
              <text x={x + barW / 2} y={height - 12} textAnchor="middle" fontSize="11.5" fill="#475467" fontFamily="Plus Jakarta Sans, sans-serif">
                {d.label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
