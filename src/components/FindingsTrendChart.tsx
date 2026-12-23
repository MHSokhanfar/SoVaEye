import { useMemo, useState } from 'react';
import {
  Area,
  Bar,
  BarChart,
  CartesianGrid,
  ComposedChart,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { TrendingDown, TrendingUp, Minus } from 'lucide-react';
import type { ScanHistoryEntry } from '../types/sovaeye';
import { buildFindingsTrendData } from '../utils/assessmentUtils';
import { useTheme } from '../context/ThemeContext';

interface FindingsTrendChartProps {
  history: ScanHistoryEntry[];
  activeTargetUrl?: string;
}

type ChartMode = 'critical-high' | 'severity-lines' | 'severity-breakdown';

export function FindingsTrendChart({
  history,
  activeTargetUrl,
}: FindingsTrendChartProps) {
  const { theme } = useTheme();
  const [chartMode, setChartMode] = useState<ChartMode>('critical-high');
  const [scopeFilter, setScopeFilter] = useState<'current' | 'all'>('all');

  const isDark = theme === 'dark';
  const gridStroke = isDark ? '#1E293B' : '#E2E8F0';
  const axisTickColor = isDark ? '#94A3B8' : '#64748B';
  const axisLineColor = isDark ? '#334155' : '#CBD5E1';
  const tooltipStyle = isDark
    ? {
        backgroundColor: '#0F172A',
        border: '1px solid #334155',
        borderRadius: '6px',
        fontSize: '12px',
        color: '#F1F5F9',
      }
    : {
        backgroundColor: '#FFFFFF',
        border: '1px solid #CBD5E1',
        borderRadius: '6px',
        fontSize: '12px',
        color: '#0F172A',
      };

  const uniqueTargets = useMemo(
    () =>
      Array.from(
        new Set(history.map((entry) => entry.report.assessment_scope.target_url))
      ),
    [history]
  );

  const effectiveTargetFilter =
    scopeFilter === 'current' && activeTargetUrl ? activeTargetUrl : 'All';

  const trendData = useMemo(
    () => buildFindingsTrendData(history, effectiveTargetFilter, 10),
    [history, effectiveTargetFilter]
  );

  const latestPoint = trendData.length > 0 ? trendData[trendData.length - 1] : null;
  const firstPoint = trendData.length > 0 ? trendData[0] : null;
  const deltaCriticalHigh =
    latestPoint && firstPoint
      ? latestPoint.criticalHigh - firstPoint.criticalHigh
      : 0;
  const deltaTotal =
    latestPoint && firstPoint ? latestPoint.total - firstPoint.total : 0;

  return (
    <section
      className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111827]"
      data-testid="findings-trend-section"
    >
      <div className="flex flex-col justify-between gap-4 border-b border-slate-100 pb-4 dark:border-slate-800 lg:flex-row lg:items-center">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Critical &amp; High Severity Trend (Last 10 Scans)
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Tracks Critical and High severity findings across up to the last 10 scans recorded in history.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {uniqueTargets.length > 1 && activeTargetUrl && (
            <select
              aria-label="Filter trend chart by target"
              value={scopeFilter}
              onChange={(e) => setScopeFilter(e.target.value as 'current' | 'all')}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-[#0D1424] dark:text-slate-200"
            >
              <option value="all">All Targets ({history.length} runs)</option>
              <option value="current">Current Target Only</option>
            </select>
          )}

          <div
            role="group"
            aria-label="Chart view mode"
            className="inline-flex flex-wrap rounded-md border border-slate-200 bg-slate-100 p-0.5 dark:border-slate-800 dark:bg-[#0D1424]"
          >
            <button
              type="button"
              onClick={() => setChartMode('critical-high')}
              aria-pressed={chartMode === 'critical-high'}
              className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                chartMode === 'critical-high'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-[#1E293B] dark:text-white'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              Critical &amp; High Trend
            </button>
            <button
              type="button"
              onClick={() => setChartMode('severity-lines')}
              aria-pressed={chartMode === 'severity-lines'}
              className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                chartMode === 'severity-lines'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-[#1E293B] dark:text-white'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              All Severities (Line)
            </button>
            <button
              type="button"
              onClick={() => setChartMode('severity-breakdown')}
              aria-pressed={chartMode === 'severity-breakdown'}
              className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                chartMode === 'severity-breakdown'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-[#1E293B] dark:text-white'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              Severity Breakdown
            </button>
          </div>
        </div>
      </div>

      {/* Unboxed KPI Strip */}
      <div className="grid grid-cols-2 gap-4 border-b border-slate-100 py-4 dark:border-slate-800 sm:grid-cols-4">
        <div>
          <span className="block text-xs font-medium text-slate-500 dark:text-slate-400">Scans Plotted (Max 10)</span>
          <p className="mt-1 font-mono text-xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
            {trendData.length}
          </p>
        </div>
        <div>
          <span className="block text-xs font-medium text-slate-500 dark:text-slate-400">Latest Critical + High</span>
          <p className="mt-1 font-mono text-xl font-bold tabular-nums text-red-600 dark:text-red-400">
            {latestPoint ? latestPoint.criticalHigh : 0}
          </p>
        </div>
        <div>
          <span className="block text-xs font-medium text-slate-500 dark:text-slate-400">Critical + High Change</span>
          <p
            className={`mt-1 flex items-center gap-1 font-mono text-xl font-bold tabular-nums ${
              deltaCriticalHigh < 0
                ? 'text-emerald-700 dark:text-emerald-400'
                : deltaCriticalHigh > 0
                  ? 'text-red-600 dark:text-red-400'
                  : 'text-slate-700 dark:text-slate-300'
            }`}
          >
            {deltaCriticalHigh < 0 ? (
              <TrendingDown className="h-4 w-4" />
            ) : deltaCriticalHigh > 0 ? (
              <TrendingUp className="h-4 w-4" />
            ) : (
              <Minus className="h-4 w-4" />
            )}
            <span>
              {deltaCriticalHigh > 0 ? `+${deltaCriticalHigh}` : deltaCriticalHigh}
            </span>
          </p>
        </div>
        <div>
          <span className="block text-xs font-medium text-slate-500 dark:text-slate-400">Total Findings Change</span>
          <p
            className={`mt-1 font-mono text-xl font-bold tabular-nums ${
              deltaTotal < 0
                ? 'text-emerald-700 dark:text-emerald-400'
                : deltaTotal > 0
                  ? 'text-amber-700 dark:text-amber-400'
                  : 'text-slate-700 dark:text-slate-300'
            }`}
          >
            {deltaTotal > 0 ? `+${deltaTotal}` : deltaTotal}
          </p>
        </div>
      </div>

      {/* Recharts Canvas */}
      {trendData.length === 0 ? (
        <div className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
          No historical scan runs recorded for this scope yet. Execute an assessment to populate trend telemetry.
        </div>
      ) : (
        <div className="mt-5 h-[260px] w-full min-w-0" data-testid="findings-trend-chart">
          <ResponsiveContainer width="100%" height={260}>
            {chartMode === 'severity-lines' ? (
              <LineChart
                data={trendData}
                margin={{ top: 8, right: 16, left: -12, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: axisTickColor, fontSize: 11 }}
                  axisLine={{ stroke: axisLineColor }}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: axisTickColor, fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend
                  itemSorter={null}
                  wrapperStyle={{ fontSize: '12px', paddingTop: '8px' }}
                />
                <Line
                  type="monotone"
                  dataKey="critical"
                  name="Critical"
                  stroke="#991B1B"
                  strokeWidth={2.2}
                  dot={{ r: 3.5, fill: '#991B1B' }}
                  activeDot={{ r: 5 }}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="high"
                  name="High"
                  stroke="#DC2626"
                  strokeWidth={2.2}
                  dot={{ r: 3.5, fill: '#DC2626' }}
                  activeDot={{ r: 5 }}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="medium"
                  name="Medium"
                  stroke="#D97706"
                  strokeWidth={2}
                  dot={{ r: 3, fill: '#D97706' }}
                  activeDot={{ r: 5 }}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="low"
                  name="Low"
                  stroke="#2563EB"
                  strokeWidth={2}
                  dot={{ r: 3, fill: '#2563EB' }}
                  activeDot={{ r: 5 }}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="informational"
                  name="Informational"
                  stroke="#64748B"
                  strokeWidth={1.75}
                  strokeDasharray="4 4"
                  dot={{ r: 2.5, fill: '#64748B' }}
                  isAnimationActive={false}
                />
              </LineChart>
            ) : chartMode === 'critical-high' ? (
              <ComposedChart
                data={trendData}
                margin={{ top: 8, right: 16, left: -12, bottom: 4 }}
              >
                <defs>
                  <linearGradient id="sovaCritHighFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#DC2626" stopOpacity={0.22} />
                    <stop offset="95%" stopColor="#DC2626" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: axisTickColor, fontSize: 11 }}
                  axisLine={{ stroke: axisLineColor }}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: axisTickColor, fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend
                  itemSorter={null}
                  wrapperStyle={{ fontSize: '12px', paddingTop: '8px' }}
                />
                <Area
                  type="monotone"
                  dataKey="criticalHigh"
                  name="Critical + High Total"
                  stroke="#DC2626"
                  strokeWidth={2.2}
                  fill="url(#sovaCritHighFill)"
                  dot={{ r: 3.5, fill: '#DC2626' }}
                  activeDot={{ r: 5, fill: '#DC2626' }}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="critical"
                  name="Critical"
                  stroke="#991B1B"
                  strokeWidth={2}
                  dot={{ r: 3, fill: '#991B1B' }}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="high"
                  name="High"
                  stroke="#EA580C"
                  strokeWidth={2}
                  strokeDasharray="4 4"
                  dot={{ r: 3, fill: '#EA580C' }}
                  isAnimationActive={false}
                />
              </ComposedChart>
            ) : (
              <BarChart
                data={trendData}
                margin={{ top: 8, right: 16, left: -12, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke={gridStroke} vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: axisTickColor, fontSize: 11 }}
                  axisLine={{ stroke: axisLineColor }}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: axisTickColor, fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend
                  itemSorter={null}
                  wrapperStyle={{ fontSize: '12px', paddingTop: '8px' }}
                />
                <Bar dataKey="critical" name="Critical" stackId="sev" fill="#991B1B" isAnimationActive={false} />
                <Bar dataKey="high" name="High" stackId="sev" fill="#DC2626" isAnimationActive={false} />
                <Bar dataKey="medium" name="Medium" stackId="sev" fill="#D97706" isAnimationActive={false} />
                <Bar dataKey="low" name="Low" stackId="sev" fill="#2563EB" isAnimationActive={false} />
                <Bar
                  dataKey="informational"
                  name="Informational"
                  stackId="sev"
                  fill="#94A3B8"
                  isAnimationActive={false}
                />
              </BarChart>
            )}
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
}
