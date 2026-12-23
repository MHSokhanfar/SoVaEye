import type { ReactNode } from 'react';
import { ChevronRight } from 'lucide-react';

export interface PanelProps {
  children: ReactNode;
  className?: string;
  padded?: boolean;
  'data-testid'?: string;
}

export function Panel({
  children,
  className = '',
  padded = true,
  'data-testid': testId,
}: PanelProps) {
  return (
    <section
      data-testid={testId}
      className={`rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111827] ${
        padded ? 'p-5' : ''
      } ${className}`}
    >
      {children}
    </section>
  );
}

export function PanelHeader({
  title,
  description,
  actions,
  className = '',
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`flex flex-col justify-between gap-3 sm:flex-row sm:items-center ${className}`}
    >
      <div className="min-w-0">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{title}</h2>
        {description && (
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{description}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

export function StatMetric({
  label,
  value,
  subtext,
  tone = 'neutral',
}: {
  label: string;
  value: string | number;
  subtext?: string;
  tone?: 'neutral' | 'danger' | 'warning' | 'success' | 'accent';
}) {
  const valueTone: Record<typeof tone, string> = {
    neutral: 'text-slate-900 dark:text-slate-50',
    danger: 'text-red-600 dark:text-red-400',
    warning: 'text-amber-600 dark:text-amber-400',
    success: 'text-emerald-600 dark:text-emerald-400',
    accent: 'text-blue-600 dark:text-blue-400',
  };

  return (
    <div className="rounded-lg border border-slate-200 bg-white px-4 py-3.5 dark:border-slate-800 dark:bg-[#111827]">
      <div className="text-xs font-medium text-slate-500 dark:text-slate-400">{label}</div>
      <div
        className={`mt-1.5 font-mono text-2xl font-semibold tracking-tight tabular-nums ${valueTone[tone]}`}
      >
        {value}
      </div>
      {subtext && (
        <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">{subtext}</div>
      )}
    </div>
  );
}

export interface BreadcrumbItem {
  label: string;
  onClick?: () => void;
}

export function Breadcrumbs({ items }: { items: readonly BreadcrumbItem[] }) {
  if (items.length === 0) return null;
  return (
    <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
      {items.map((item, idx) => {
        const isLast = idx === items.length - 1;
        return (
          <span key={`${item.label}-${idx}`} className="inline-flex items-center gap-1.5">
            {idx > 0 && <ChevronRight className="h-3.5 w-3.5 opacity-60" aria-hidden="true" />}
            {item.onClick && !isLast ? (
              <button
                type="button"
                onClick={item.onClick}
                className="transition-colors hover:text-slate-900 dark:hover:text-slate-100"
              >
                {item.label}
              </button>
            ) : (
              <span
                aria-current={isLast ? 'page' : undefined}
                className={isLast ? 'font-medium text-slate-700 dark:text-slate-200' : ''}
              >
                {item.label}
              </span>
            )}
          </span>
        );
      })}
    </nav>
  );
}

export function PageHeader({
  title,
  description,
  breadcrumbs,
  actions,
}: {
  title: string;
  description?: string;
  breadcrumbs?: readonly BreadcrumbItem[];
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-col justify-between gap-4 border-b border-slate-200 pb-5 dark:border-slate-800 lg:flex-row lg:items-end">
      <div className="min-w-0 space-y-1">
        {breadcrumbs && breadcrumbs.length > 0 && <Breadcrumbs items={breadcrumbs} />}
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
          {title}
        </h1>
        {description && (
          <p className="max-w-3xl text-sm text-slate-600 dark:text-slate-400">{description}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}
