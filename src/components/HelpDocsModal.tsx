import { BookOpen, ShieldCheck, AlertTriangle } from 'lucide-react';
import { Button, Modal } from './ui';
import type { NavTab } from '../types/sovaeye';

export function HelpDocsModal({
  open,
  onClose,
  onNavigate,
}: {
  open: boolean;
  onClose: () => void;
  onNavigate: (tab: NavTab) => void;
}) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="SoVaEye Documentation & Operational Guardrails"
      description="Product Owner & Developer: Mohammad Hossein Sokhanfar · Operational Classification: Pilot-Ready"
      maxWidth="max-w-2xl"
      footer={
        <Button variant="primary" size="sm" onClick={onClose}>
          Close
        </Button>
      }
    >
      <div className="space-y-5 text-sm text-slate-700 dark:text-slate-300">
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
            <div className="text-xs text-slate-500 dark:text-slate-400">Web &amp; API Scanners</div>
            <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              19 / 19
            </div>
            <div className="text-xs text-emerald-700 dark:text-emerald-400">Implemented &amp; Verified</div>
          </div>
          <div className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
            <div className="text-xs text-slate-500 dark:text-slate-400">Enterprise Modules</div>
            <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              60 / 60
            </div>
            <div className="text-xs text-emerald-700 dark:text-emerald-400">8 Security Domains</div>
          </div>
          <div className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
            <div className="text-xs text-slate-500 dark:text-slate-400">Base Infrastructure Adapters</div>
            <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              11 / 11
            </div>
            <div className="text-xs text-amber-700 dark:text-amber-400">Real Vendor Verified: 0/11</div>
          </div>
        </div>

        <div className="space-y-2">
          <h3 className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <ShieldCheck className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            Non-Destructive, Read-Only &amp; Enterprise IAM Controls
          </h3>
          <ul className="list-disc space-y-1 pl-5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            <li>
              All target assessments require explicit authorization confirmation and enforce SSRF,
              private IP, cloud metadata, and read-only transport boundaries.
            </li>
            <li>
              Access to workspaces, integrations, backup/restore, and diagnostics is governed by
              multi-user Enterprise IAM with 83 fine-grained RBAC permissions, HttpOnly session
              cookies, and CSRF protection.
            </li>
            <li>
              Simulation Lab runs execute strictly offline with synthetic fixtures and never alter
              real connection profiles or external vendor verification counts.
            </li>
          </ul>
        </div>

        <div className="flex items-start gap-2.5 rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-800/60 dark:bg-amber-950/30 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <div>
            <span className="font-semibold">Enterprise Pilot-Ready Classification:</span> SoVaEye
            is deployed as a Single-Node Node.js + Embedded SQLite WAL platform created and
            developed by Mohammad Hossein Sokhanfar. Live external vendor appliance verification
            currently stands at <span className="font-mono">0/11</span>.
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 pt-1">
          <Button
            variant="secondary"
            size="sm"
            icon={<BookOpen className="h-3.5 w-3.5" />}
            onClick={() => {
              onClose();
              onNavigate('integrations');
            }}
          >
            Open Python CLI &amp; Source Explorer
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              onClose();
              onNavigate('simulation');
            }}
          >
            Open Offline Simulation Lab
          </Button>
        </div>
      </div>
    </Modal>
  );
}
