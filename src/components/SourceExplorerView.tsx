import { useEffect, useState } from 'react';
import { Copy, Download, FileCode, Terminal } from 'lucide-react';
import type { SourceFileNode } from '../types/sovaeye';
import { formatBytes } from '../utils/assessmentUtils';
import { useAuth } from '../context/OperatorAuthContext';

interface SourceExplorerViewProps {
  onDownloadZip: () => void;
  isDownloadingZip: boolean;
}

export function SourceExplorerView({
  onDownloadZip,
  isDownloadingZip,
}: SourceExplorerViewProps) {
  const { authHeaders } = useAuth();
  const [files, setFiles] = useState<SourceFileNode[]>([]);
  const [selectedPath, setSelectedPath] = useState<string>('README.md');
  const [content, setContent] = useState<string>('');
  const [loadingTree, setLoadingTree] = useState<boolean>(true);
  const [loadingFile, setLoadingFile] = useState<boolean>(false);
  const [copiedFile, setCopiedFile] = useState<boolean>(false);

  useEffect(() => {
    let active = true;
    fetch('/api/source/tree', {
      credentials: 'include',
      headers: authHeaders ?? {},
    })
      .then((r) => r.json())
      .then((data) => {
        if (!active) return;
        const list = Array.isArray(data.files) ? data.files : [];
        setFiles(list);
        if (list.length > 0 && !list.some((f: SourceFileNode) => f.path === 'README.md')) {
          setSelectedPath(list[0].path);
        }
      })
      .finally(() => {
        if (active) setLoadingTree(false);
      });
    return () => {
      active = false;
    };
  }, [authHeaders]);

  useEffect(() => {
    if (!selectedPath) return;
    let active = true;
    setLoadingFile(true);
    fetch(`/api/source/file?path=${encodeURIComponent(selectedPath)}`, {
      credentials: 'include',
      headers: authHeaders ?? {},
    })
      .then((r) => r.json())
      .then((data) => {
        if (!active) return;
        setContent(typeof data.content === 'string' ? data.content : '');
      })
      .finally(() => {
        if (active) setLoadingFile(false);
      });
    return () => {
      active = false;
    };
  }, [selectedPath, authHeaders]);

  const handleCopyContent = async () => {
    await navigator.clipboard.writeText(content);
    setCopiedFile(true);
    setTimeout(() => setCopiedFile(false), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 border-b border-slate-200 pb-5 sm:flex-row sm:items-end dark:border-slate-800">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            SoVaEye Python 3.11+ CLI & Source Package
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Browse every implemented Python module, install script, custom plugin, documentation file, and automated pytest suite.
          </p>
        </div>
        <button
          type="button"
          onClick={onDownloadZip}
          disabled={isDownloadingZip}
          className="inline-flex items-center gap-2 whitespace-nowrap shrink-0 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60 dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          <Download className="h-4 w-4" />
          <span>{isDownloadingZip ? 'Packaging...' : 'Download Complete SoVaEye.zip'}</span>
        </button>
      </div>

      {/* Quick Install Commands (Linux & Windows) */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:bg-[#111827] dark:border-slate-800">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <Terminal className="h-4 w-4 text-slate-500 dark:text-slate-400" />
            <span>Linux / macOS Quick Install</span>
          </div>
          <pre className="mt-2 overflow-x-auto rounded-md bg-slate-950 p-3 font-mono text-xs text-slate-100">
{`unzip SoVaEye-python-v1.0.0.zip && cd SoVaEye
chmod +x scripts/install.sh && ./scripts/install.sh
source .venv/bin/activate
sovaeye scan --target https://example.com --profile passive --confirm-authorized`}
          </pre>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:bg-[#111827] dark:border-slate-800">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <Terminal className="h-4 w-4 text-slate-500 dark:text-slate-400" />
            <span>Windows (PowerShell) Quick Install</span>
          </div>
          <pre className="mt-2 overflow-x-auto rounded-md bg-slate-950 p-3 font-mono text-xs text-slate-100">
{`Expand-Archive SoVaEye-python-v1.0.0.zip -DestinationPath .
cd SoVaEye; .\\scripts\\install.ps1
.\\.venv\\Scripts\\Activate.ps1
sovaeye plugins list && pytest -v`}
          </pre>
        </div>
      </div>

      {/* Source Explorer */}
      <div className="grid grid-cols-1 overflow-hidden rounded-lg border border-slate-200 bg-white lg:grid-cols-12 dark:bg-[#111827] dark:border-slate-800">
        <aside className="lg:col-span-4 border-b border-slate-200 lg:border-b-0 lg:border-r max-h-[560px] overflow-y-auto dark:border-slate-800">
          <div className="sticky top-0 border-b border-slate-200 bg-slate-50 px-4 py-2.5 text-xs font-semibold text-slate-600 tabular-nums dark:bg-[#0D1424] dark:border-slate-800 dark:text-slate-400">
            Repository Files ({files.length})
          </div>
          {loadingTree ? (
            <div className="p-4 text-xs text-slate-500 dark:text-slate-400">Loading Python repository tree...</div>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {files.map((file) => {
                const isSelected = file.path === selectedPath;
                return (
                  <li key={file.path}>
                    <button
                      type="button"
                      onClick={() => setSelectedPath(file.path)}
                      className={`flex w-full items-center justify-between gap-2 px-4 py-2 text-left text-xs transition-colors ${
                        isSelected
                          ? 'bg-slate-900 text-white dark:bg-blue-600' : 'text-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800/60 dark:text-slate-300'
                      }`}
                    >
                      <span className="flex items-center gap-2 truncate font-mono">
                        <FileCode className="h-3.5 w-3.5 shrink-0 opacity-70" />
                        <span className="truncate">{file.path}</span>
                      </span>
                      <span className="shrink-0 font-mono text-[11px] tabular-nums opacity-70">
                        {formatBytes(file.size)}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </aside>

        <div className="lg:col-span-8 flex flex-col max-h-[560px]">
          <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-4 py-2.5 dark:bg-[#0D1424] dark:border-slate-800">
            <span className="font-mono text-xs font-medium text-slate-800 truncate dark:text-slate-200">
              SoVaEye/{selectedPath}
            </span>
            <button
              type="button"
              onClick={handleCopyContent}
              className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300"
            >
              <Copy className="h-3.5 w-3.5" />
              <span>{copiedFile ? 'Copied' : 'Copy File'}</span>
            </button>
          </div>
          <div className="flex-1 overflow-auto bg-slate-950 p-4">
            {loadingFile ? (
              <div className="font-mono text-xs text-slate-400">Loading file contents...</div>
            ) : (
              <pre
                className={`font-mono text-xs leading-relaxed text-slate-100 ${
                  selectedPath.endsWith('.md') ? 'whitespace-pre-wrap break-words' : 'whitespace-pre'
                }`}
              >
                {content}
              </pre>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
