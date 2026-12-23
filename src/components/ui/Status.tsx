import type { ReactNode } from 'react';
import type { Severity } from '../../types/sovaeye';

export type StatusTone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

const TONE_TEXT: Record<StatusTone, string> = {
  success: 'text-emerald-700 dark:text-emerald-400',
  warning: 'text-amber-700 dark:text-amber-400',
  danger: 'text-red-700 dark:text-red-400',
  info: 'text-blue-700 dark:text-blue-400',
  neutral: 'text-slate-600 dark:text-slate-400',
};

const TONE_BADGE: Record<StatusTone, string> = {
  success: 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-800/70',
  warning: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/50 dark:text-amber-300 dark:border-amber-800/70',
  danger: 'bg-red-50 text-red-800 border-red-200 dark:bg-red-950/50 dark:text-red-300 dark:border-red-800/70',
  info: 'bg-blue-50 text-blue-800 border-blue-200 dark:bg-blue-950/50 dark:text-blue-300 dark:border-blue-800/70',
  neutral: 'bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800/70 dark:text-slate-300 dark:border-slate-700',
};

/**
 * Clean unboxed typographic status indicator (zero decorative pill clutter; always pairs color with text).
 */
export function StatusIndicator({
  label,
  tone = 'neutral',
  className = '',
}: {
  label: string;
  tone?: StatusTone;
  className?: string;
}) {
  return (
    <span className={`inline-flex items-center whitespace-nowrap text-xs font-medium ${TONE_TEXT[tone]} ${className}`}>
      {label}
    </span>
  );
}

/**
 * Structured semantic badge reserved for critical severity or explicit provenance warnings.
 */
export function Badge({
  children,
  tone = 'neutral',
  className = '',
}: {
  children: ReactNode;
  tone?: StatusTone;
  className?: string;
}) {
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded border px-2 py-0.5 text-xs font-medium ${TONE_BADGE[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export function SeverityLabel({ severity }: { severity: Severity }) {
  const tone: Record<Severity, StatusTone> = {
    Critical: 'danger',
    High: 'danger',
    Medium: 'warning',
    Low: 'info',
    Informational: 'neutral',
  };
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap text-xs font-semibold ${TONE_TEXT[tone[severity]]}`}
    >
      {severity}
    </span>
  );
}

export function ProgressBar({
  value,
  max = 100,
  label,
  tone = 'info',
}: {
  value: number;
  max?: number;
  label?: string;
  tone?: StatusTone;
}) {
  const pct = max > 0 ? Math.min(100, Math.max(0, Math.round((value / max) * 100))) : 0;
  const barTone: Record<StatusTone, string> = {
    success: 'bg-emerald-600 dark:bg-emerald-500',
    warning: 'bg-amber-600 dark:bg-amber-500',
    danger: 'bg-red-600 dark:bg-red-500',
    info: 'bg-blue-600 dark:bg-blue-500',
    neutral: 'bg-slate-500 dark:bg-slate-400',
  };

  return (
    <div className="space-y-1">
      {label && (
        <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
          <span>{label}</span>
          <span className="font-mono tabular-nums">
            {value}/{max} ({pct}%)
          </span>
        </div>
      )}
      <div
        role="progressbar"
        aria-valuenow={value}
        aria-valuemin={0}
        aria-valuemax={max}
        aria-label={label || 'Progress'}
        className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800"
      >
        <div
          className={`h-full rounded-full transition-all duration-200 ${barTone[tone]}`}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}

export function Tooltip({
  content,
  children,
}: {
  content: string;
  children: ReactNode;
}) {
  return (
    <span className="group relative inline-flex items-center" title={content}>
      {children}
      <span
        role="tooltip"
        className="pointer-events-none absolute bottom-full left-1/2 z-50 mb-1.5 hidden w-max max-w-xs -translate-x-1/2 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-normal text-slate-100 shadow-lg group-hover:block group-focus-within:block"
      >
        {content}
      </span>
    </span>
  );
}
