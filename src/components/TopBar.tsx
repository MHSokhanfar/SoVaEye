import { Download, ShieldCheck } from 'lucide-react';
import type { NavTab } from '../types/sovaeye';

interface TopBarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  onDownloadZip: () => void;
  isDownloadingZip: boolean;
}

const NAV_ITEMS: Array<{ id: NavTab; label: string }> = [
  { id: 'workbench', label: 'Workbench' },
  { id: 'infrastructure', label: 'Infrastructure' },
  { id: 'reports', label: 'Reports' },
  { id: 'history', label: 'History' },
  { id: 'comparison', label: 'Comparison' },
  { id: 'plugins', label: 'Plugins' },
  { id: 'configuration', label: 'Configuration' },
  { id: 'source', label: 'CLI & Source' },
];

export function TopBar({
  activeTab,
  onSelectTab,
  onDownloadZip,
  isDownloadingZip,
}: TopBarProps) {
  return (
    <header className="sticky top-0 z-30 h-14 border-b border-slate-200 bg-white">
      <div className="mx-auto flex h-full max-w-[1440px] items-center justify-between gap-4 px-6">
        <button
          type="button"
          onClick={() => onSelectTab('workbench')}
          className="flex items-center gap-2 text-slate-900 whitespace-nowrap shrink-0 focus:outline-none"
        >
          <ShieldCheck className="h-5 w-5 text-slate-900" aria-hidden="true" />
          <span className="text-[17px] font-bold tracking-tight">SoVaEye</span>
        </button>

        <nav aria-label="Primary navigation" className="flex items-center gap-1 overflow-x-auto">
          {NAV_ITEMS.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={`whitespace-nowrap shrink-0 rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <button
          type="button"
          onClick={onDownloadZip}
          disabled={isDownloadingZip}
          className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-md bg-slate-900 px-3.5 py-1.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-60"
        >
          <Download className="h-4 w-4" aria-hidden="true" />
          <span>{isDownloadingZip ? 'Packaging...' : 'Download Python CLI'}</span>
        </button>
      </div>
    </header>
  );
}
