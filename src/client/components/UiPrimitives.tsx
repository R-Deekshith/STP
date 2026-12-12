import React, { useState } from 'react';
import { AlertTriangle, CheckCircle2, HelpCircle, Info, ShieldAlert, X, XCircle } from 'lucide-react';
import type { FindingStatus, ScannerStatus, SeverityLevel } from '../../shared/types';

export function SecurityTooltip({ term, explanation }: { term: string; explanation: string }) {
  const [open, setOpen] = useState(false);
  return (
    <span className="relative inline-flex items-center gap-1">
      <span>{term}</span>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        onMouseEnter={() => setOpen(true)}
        onMouseLeave={() => setOpen(false)}
        aria-label={`Explain ${term}`}
        className="text-slate-400 hover:text-cyan-400 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 rounded"
      >
        <HelpCircle className="w-3.5 h-3.5" />
      </button>
      {open && (
        <span
          role="tooltip"
          className="absolute left-0 top-full mt-1.5 z-50 w-64 rounded-md border border-slate-700 bg-[#0B111E] p-2.5 text-xs leading-relaxed text-slate-200 shadow-xl font-normal normal-case"
        >
          {explanation}
        </span>
      )}
    </span>
  );
}

export function SeverityText({ severity }: { severity: SeverityLevel }) {
  const map: Record<SeverityLevel, { color: string; icon: React.ReactNode }> = {
    Critical: { color: 'text-rose-400', icon: <ShieldAlert className="w-3.5 h-3.5 shrink-0" /> },
    High: { color: 'text-amber-400', icon: <AlertTriangle className="w-3.5 h-3.5 shrink-0" /> },
    Medium: { color: 'text-yellow-300', icon: <Info className="w-3.5 h-3.5 shrink-0" /> },
    Low: { color: 'text-cyan-300', icon: <Info className="w-3.5 h-3.5 shrink-0" /> },
    Informational: { color: 'text-slate-400', icon: <Info className="w-3.5 h-3.5 shrink-0" /> },
  };
  const cfg = map[severity] || map.Informational;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${cfg.color} whitespace-nowrap`}>
      {cfg.icon}
      <span>{severity}</span>
    </span>
  );
}

export function ScannerStatusText({ status }: { status: ScannerStatus | string }) {
  const positive = status === 'Available' || status === 'Connected' || status === 'Installed' || status === 'Completed';
  const active = status === 'Scan Submitted' || status === 'Running';
  const partial = status === 'Completed with Errors';
  const warn = status === 'Not installed' || status === 'Not configured' || status === 'Not Connected' || status === 'Disconnected' || status === 'Skipped' || status === 'Plan restricted';
  const color = positive
    ? 'text-teal-400'
    : active
    ? 'text-cyan-400'
    : partial
    ? 'text-amber-400'
    : warn
    ? 'text-slate-400'
    : 'text-rose-400';
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${color} whitespace-nowrap`}>
      {positive || active ? (
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
      ) : partial || warn ? (
        <Info className="w-3.5 h-3.5 shrink-0" />
      ) : (
        <XCircle className="w-3.5 h-3.5 shrink-0" />
      )}
      <span>{status}</span>
    </span>
  );
}

export function FindingStatusText({ status }: { status: FindingStatus }) {
  const colorMap: Record<FindingStatus, string> = {
    Open: 'text-rose-300',
    'In Review': 'text-amber-300',
    Confirmed: 'text-orange-300',
    'False Positive': 'text-slate-400',
    'Accepted Risk': 'text-cyan-300',
    Resolved: 'text-teal-400',
  };
  return <span className={`text-xs font-medium ${colorMap[status] || 'text-slate-300'} whitespace-nowrap`}>{status}</span>;
}

export function ConfirmModal({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  destructive = false,
  loading = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  destructive?: boolean;
  loading?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true">
      <div className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0F1623] p-6">
        <div className="flex items-start justify-between gap-4">
          <h3 className="text-base font-semibold text-slate-100">{title}</h3>
          <button
            type="button"
            onClick={onCancel}
            aria-label="Close confirmation"
            className="text-slate-400 hover:text-slate-200 p-1"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <p className="mt-3 text-sm leading-relaxed text-slate-300">{message}</p>
        <div className="mt-6 flex items-center justify-end gap-3">
          <button
            type="button"
            onClick={onCancel}
            disabled={loading}
            className="px-4 py-2 text-sm font-medium text-slate-300 border border-slate-700 rounded-md hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={loading}
            className={`px-4 py-2 text-sm font-medium text-white rounded-md transition-colors whitespace-nowrap ${
              destructive ? 'bg-rose-600 hover:bg-rose-500' : 'bg-cyan-600 hover:bg-cyan-500'
            } disabled:opacity-50`}
          >
            {loading ? 'Processing...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  actionLabel,
  onAction,
}: {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#0F1623] px-6 py-12 text-center">
      <h3 className="text-base font-semibold text-slate-100">{title}</h3>
      <p className="mt-2 max-w-md mx-auto text-sm text-slate-400 leading-relaxed">{description}</p>
      {actionLabel && onAction && (
        <button
          type="button"
          onClick={onAction}
          className="mt-5 px-4 py-2 text-sm font-medium rounded-md bg-cyan-600 text-white hover:bg-cyan-500 transition-colors whitespace-nowrap"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function LoadingRows({ count = 4 }: { count?: number }) {
  return (
    <div className="space-y-3" aria-busy="true" aria-label="Loading records">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="h-11 rounded-md border border-slate-800/80 bg-[#0F1623] animate-pulse" />
      ))}
    </div>
  );
}

export function SeverityDistributionChart({
  data,
  onSelectSeverity,
}: {
  data: { Critical: number; High: number; Medium: number; Low: number; Informational: number };
  onSelectSeverity?: (sev: SeverityLevel) => void;
}) {
  const entries: Array<{ label: SeverityLevel; count: number; color: string }> = [
    { label: 'Critical', count: data.Critical, color: '#F43F5E' },
    { label: 'High', count: data.High, color: '#F59E0B' },
    { label: 'Medium', count: data.Medium, color: '#EAB308' },
    { label: 'Low', count: data.Low, color: '#06B6D4' },
    { label: 'Informational', count: data.Informational, color: '#64748B' },
  ];
  const max = Math.max(1, ...entries.map((e) => e.count));
  const total = entries.reduce((sum, e) => sum + e.count, 0);

  return (
    <div className="space-y-3">
      {entries.map((item) => {
        const pct = total > 0 ? Math.round((item.count / total) * 100) : 0;
        const widthPct = Math.round((item.count / max) * 100);
        return (
          <button
            key={item.label}
            type="button"
            onClick={() => onSelectSeverity?.(item.label)}
            className="w-full text-left group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 rounded"
          >
            <div className="flex items-center justify-between text-xs mb-1">
              <span className="font-medium text-slate-300 group-hover:text-white transition-colors">{item.label}</span>
              <span className="font-mono tabular-nums text-slate-400">
                {item.count} ({pct}%)
              </span>
            </div>
            <div className="h-2.5 w-full rounded-sm bg-slate-800/80 overflow-hidden">
              <div
                className="h-full transition-all duration-300 rounded-sm"
                style={{ width: `${item.count === 0 ? 0 : Math.max(3, widthPct)}%`, backgroundColor: item.color }}
              />
            </div>
          </button>
        );
      })}
    </div>
  );
}

export function AssessmentTrendChart({
  points,
}: {
  points: Array<{ label: string; date: string; critical: number; high: number; medium: number; low: number; total: number }>;
}) {
  if (points.length === 0) {
    return (
      <div className="h-44 flex items-center justify-center text-sm text-slate-400">
        Run assessments to plot vulnerability trends over time.
      </div>
    );
  }

  const width = 520;
  const height = 160;
  const padX = 28;
  const padY = 18;
  const maxVal = Math.max(1, ...points.map((p) => p.total));
  const stepX = points.length > 1 ? (width - padX * 2) / (points.length - 1) : 0;

  const coords = points.map((p, idx) => {
    const x = points.length === 1 ? width / 2 : padX + idx * stepX;
    const y = height - padY - ((p.total / maxVal) * (height - padY * 2));
    return { x, y, ...p };
  });

  const linePath = coords.map((c, idx) => `${idx === 0 ? 'M' : 'L'} ${c.x} ${c.y}`).join(' ');

  return (
    <div className="w-full overflow-x-auto">
      <svg viewBox={`0 0 ${width} ${height + 24}`} className="w-full h-48" role="img" aria-label="Findings trend across assessments">
        {[0, 0.5, 1].map((ratio) => {
          const y = height - padY - ratio * (height - padY * 2);
          return (
            <g key={ratio}>
              <line x1={padX} y1={y} x2={width - padX} y2={y} stroke="#1E293B" strokeDasharray="3 3" />
              <text x={4} y={y + 4} fill="#64748B" fontSize="10" className="font-mono">
                {Math.round(maxVal * ratio)}
              </text>
            </g>
          );
        })}
        {coords.length > 1 && <path d={linePath} fill="none" stroke="#06B6D4" strokeWidth="2" />}
        {coords.map((c, i) => (
          <g key={i}>
            <circle cx={c.x} cy={c.y} r="4" fill="#0F1623" stroke="#06B6D4" strokeWidth="2">
              <title>{`${c.label} (${c.date}): ${c.total} findings (${c.critical} Critical, ${c.high} High)`}</title>
            </circle>
            <text x={c.x} y={height + 14} textAnchor="middle" fill="#94A3B8" fontSize="10" className="font-mono">
              {c.date.slice(5)}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}
