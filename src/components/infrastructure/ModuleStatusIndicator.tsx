import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  FileWarning,
} from 'lucide-react';
import type { AssessmentModuleStatus } from '../../infrastructure/modules/types';

export type VisualModuleStatus =
  | AssessmentModuleStatus
  | 'insufficient_evidence';

interface ModuleStatusIndicatorProps {
  status: VisualModuleStatus;
  compact?: boolean;
}

const STATUS_CONFIG: Record<
  VisualModuleStatus,
  {
    label: string;
    shortLabel: string;
    textClass: string;
    icon: typeof CheckCircle2;
  }
> = {
  implemented: {
    label: 'Implemented',
    shortLabel: 'Implemented',
    textClass: 'text-emerald-700 dark:text-emerald-400',
    icon: CheckCircle2,
  },
  partial: {
    label: 'Partial',
    shortLabel: 'Partial',
    textClass: 'text-amber-700 dark:text-amber-400',
    icon: AlertTriangle,
  },
  planned: {
    label: 'Planned',
    shortLabel: 'Planned',
    textClass: 'text-slate-600 dark:text-slate-400',
    icon: Clock,
  },
  unsupported: {
    label: 'Unsupported',
    shortLabel: 'Unsupported',
    textClass: 'text-red-700 dark:text-red-400',
    icon: Ban,
  },
  insufficient_evidence: {
    label: 'Insufficient Evidence',
    shortLabel: 'Insufficient Evidence',
    textClass: 'text-amber-800 dark:text-amber-300',
    icon: FileWarning,
  },
};

export function ModuleStatusIndicator({
  status,
  compact = false,
}: ModuleStatusIndicatorProps) {
  const cfg = STATUS_CONFIG[status];
  const Icon = cfg.icon;

  return (
    <span
      data-status={status}
      className={`inline-flex items-center gap-1.5 whitespace-nowrap font-medium ${
        compact ? 'text-[11px]' : 'text-xs'
      } ${cfg.textClass}`}
    >
      <Icon
        className={compact ? 'h-3.5 w-3.5 shrink-0' : 'h-4 w-4 shrink-0'}
        aria-hidden="true"
      />
      <span>{compact ? cfg.shortLabel : cfg.label}</span>
    </span>
  );
}
