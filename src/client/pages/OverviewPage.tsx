import React, { useEffect, useState } from 'react';
import { ArrowUpRight, Play, Plus, RefreshCw } from 'lucide-react';
import { api, type OverviewResponse } from '../api';
import {
  AssessmentTrendChart,
  EmptyState,
  LoadingRows,
  ScannerStatusText,
  SecurityTooltip,
  SeverityDistributionChart,
  SeverityText,
} from '../components/UiPrimitives';
import type { SeverityLevel } from '../../shared/types';

export type NavSection =
  | 'overview'
  | 'projects'
  | 'scans'
  | 'scanners'
  | 'findings'
  | 'integrations'
  | 'reports'
  | 'activity'
  | 'settings';

export function OverviewPage({
  onNavigate,
  onFilterFindings,
  onSelectProject,
  onTriggerDemoLoad,
}: {
  onNavigate: (section: NavSection) => void;
  onFilterFindings: (filter: { severity?: SeverityLevel; status?: string }) => void;
  onSelectProject: (projectId: string) => void;
  onTriggerDemoLoad: () => void;
}) {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getOverview();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load dashboard overview.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadOverview();
  }, []);

  if (loading && !data) {
    return <LoadingRows count={6} />;
  }

  if (error) {
    return (
      <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-5 text-sm text-rose-200 flex items-center justify-between">
        <span>{error}</span>
        <button
          type="button"
          onClick={loadOverview}
          className="px-3 py-1.5 rounded bg-rose-600 text-white text-xs font-medium hover:bg-rose-500"
        >
          Retry
        </button>
      </div>
    );
  }

  if (!data) return null;

  const { stats } = data;
  const isWorkspaceEmpty = stats.totalProjects === 0 && stats.totalAssessments === 0;

  return (
    <div className="space-y-6">
      {isWorkspaceEmpty && (
        <div className="rounded-lg border border-cyan-500/30 bg-[#0F1623] p-6">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold text-white">Welcome to your Security Testing Workspace</h2>
              <p className="mt-1.5 text-sm text-slate-300 max-w-2xl leading-relaxed">
                Every metric on this dashboard comes directly from stored assessments, external security API integrations, and vulnerability intelligence feeds (OSV.dev, FIRST EPSS, CISA KEV). Create a project, connect external providers or upload a ZIP archive, or load a clearly labeled Demo Dataset to inspect the workflow.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={() => onNavigate('projects')}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 transition-colors whitespace-nowrap"
              >
                <Plus className="w-4 h-4" />
                <span>Create First Project</span>
              </button>
              <button
                type="button"
                onClick={onTriggerDemoLoad}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-md border border-slate-700 text-slate-200 hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                <Play className="w-4 h-4 text-teal-400" />
                <span>Load Labeled Demo Data</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Primary KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3">
        <button
          type="button"
          onClick={() => onNavigate('projects')}
          className="text-left p-4 rounded-lg border border-slate-800 bg-[#0F1623] hover:border-slate-700 transition-colors"
        >
          <div className="text-xs text-slate-400">Projects</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-white">{stats.totalProjects}</div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('scans')}
          className="text-left p-4 rounded-lg border border-slate-800 bg-[#0F1623] hover:border-slate-700 transition-colors"
        >
          <div className="text-xs text-slate-400">Assessments</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-white">{stats.totalAssessments}</div>
        </button>

        <button
          type="button"
          onClick={() => {
            onFilterFindings({});
            onNavigate('findings');
          }}
          className="text-left p-4 rounded-lg border border-slate-800 bg-[#0F1623] hover:border-slate-700 transition-colors"
        >
          <div className="text-xs text-slate-400">Total Findings</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-white">{stats.totalFindings}</div>
        </button>

        <button
          type="button"
          onClick={() => {
            onFilterFindings({ severity: 'Critical' });
            onNavigate('findings');
          }}
          className="text-left p-4 rounded-lg border border-slate-800 bg-[#0F1623] hover:border-rose-500/40 transition-colors"
        >
          <div className="text-xs text-rose-300">Critical</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-rose-400">{stats.criticalFindings}</div>
        </button>

        <button
          type="button"
          onClick={() => {
            onFilterFindings({ severity: 'High' });
            onNavigate('findings');
          }}
          className="text-left p-4 rounded-lg border border-slate-800 bg-[#0F1623] hover:border-amber-500/40 transition-colors"
        >
          <div className="text-xs text-amber-300">High</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-amber-400">{stats.highFindings}</div>
        </button>

        <button
          type="button"
          onClick={() => {
            onFilterFindings({ severity: 'Medium' });
            onNavigate('findings');
          }}
          className="text-left p-4 rounded-lg border border-slate-800 bg-[#0F1623] hover:border-slate-700 transition-colors"
        >
          <div className="text-xs text-slate-400">Medium / Low</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-200">
            {stats.mediumFindings + stats.lowFindings}
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            onFilterFindings({ status: 'Resolved' });
            onNavigate('findings');
          }}
          className="text-left p-4 rounded-lg border border-slate-800 bg-[#0F1623] hover:border-teal-500/40 transition-colors"
        >
          <div className="text-xs text-teal-300">Fixed</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-teal-400">{stats.fixedFindings}</div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('scanners')}
          className="text-left p-4 rounded-lg border border-slate-800 bg-[#0F1623] hover:border-cyan-500/40 transition-colors"
        >
          <div className="text-xs text-slate-400">Scanners Ready</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-cyan-400">
            {stats.availableScanners}/{stats.totalScanners}
          </div>
        </button>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#0F1623] p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Active Findings by Severity</h3>
            <button
              type="button"
              onClick={() => {
                onFilterFindings({});
                onNavigate('findings');
              }}
              className="text-xs text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
            >
              <span>Inspect all</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <SeverityDistributionChart
            data={data.severityBreakdown}
            onSelectSeverity={(sev) => {
              onFilterFindings({ severity: sev });
              onNavigate('findings');
            }}
          />
        </div>

        <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#0F1623] p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Assessment Finding Trend</h3>
            <button
              type="button"
              onClick={loadOverview}
              className="text-xs text-slate-400 hover:text-slate-200 inline-flex items-center gap-1"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Refresh</span>
            </button>
          </div>
          <AssessmentTrendChart points={data.trendPoints} />
        </div>
      </div>

      {/* Operational Scanners & Projects Requiring Attention */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 rounded-lg border border-slate-800 bg-[#0F1623] p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">
                <SecurityTooltip
                  term="Verified Provider Readiness"
                  explanation="STP validates each security provider API and public vulnerability intelligence feed directly. Authenticated providers require API tokens in Integrations."
                />
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Operational categories: {data.operationalCategories.join(' · ') || 'None verified'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('scanners')}
              className="text-xs text-cyan-400 hover:text-cyan-300 whitespace-nowrap"
            >
              Scanner Center
            </button>
          </div>

          <div className="divide-y divide-slate-800/80">
            {data.scanners.slice(0, 8).map((s) => (
              <div key={s.id} className="py-2.5 flex items-center justify-between gap-3 text-sm">
                <div className="min-w-0">
                  <div className="font-medium text-slate-200 truncate">{s.name}</div>
                  <div className="text-xs text-slate-400">
                    {s.category} · {s.integrationMethod}
                  </div>
                </div>
                <ScannerStatusText status={s.status} />
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-6 rounded-lg border border-slate-800 bg-[#0F1623] p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Projects Requiring Attention</h3>
            <button
              type="button"
              onClick={() => onNavigate('projects')}
              className="text-xs text-cyan-400 hover:text-cyan-300 whitespace-nowrap"
            >
              View Projects
            </button>
          </div>

          {data.projectsRequiringAttention.length === 0 ? (
            <EmptyState
              title="No Critical or High Backlogs"
              description="Projects with unresolved Critical or High severity findings will be prioritized here automatically."
            />
          ) : (
            <div className="divide-y divide-slate-800/80">
              {data.projectsRequiringAttention.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => {
                    onSelectProject(p.id);
                    onNavigate('projects');
                  }}
                  className="w-full py-3 flex items-center justify-between gap-4 text-left hover:bg-slate-800/30 px-2 rounded transition-colors"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-slate-100 truncate">{p.name}</div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      {p.projectType} · {p.scanCount ?? 0} assessments
                    </div>
                  </div>
                  <div className="text-right font-mono tabular-nums text-xs shrink-0">
                    <span className="text-rose-400 font-semibold">{p.criticalCount ?? 0} Crit</span>
                    <span className="text-slate-600 mx-1.5">/</span>
                    <span className="text-amber-400 font-semibold">{p.highCount ?? 0} High</span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Critical Findings & Recent Assessments */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#0F1623] p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Recent Critical Findings</h3>
            <button
              type="button"
              onClick={() => {
                onFilterFindings({ severity: 'Critical' });
                onNavigate('findings');
              }}
              className="text-xs text-cyan-400 hover:text-cyan-300"
            >
              Triage Findings
            </button>
          </div>
          {data.recentCriticalFindings.length === 0 ? (
            <p className="text-sm text-slate-400 py-4">No Critical vulnerabilities recorded in this workspace.</p>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {data.recentCriticalFindings.map((f) => (
                <div key={f.id} className="py-3 flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-100 truncate">{f.title}</div>
                    <div className="text-xs text-slate-400 mt-0.5 font-mono truncate">
                      {f.projectName} · {f.affectedComponent}
                      {f.lineNumber ? `:${f.lineNumber}` : ''}
                    </div>
                  </div>
                  <SeverityText severity={f.severity} />
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#0F1623] p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Recent Activity</h3>
            <button
              type="button"
              onClick={() => onNavigate('activity')}
              className="text-xs text-cyan-400 hover:text-cyan-300"
            >
              Full Audit Log
            </button>
          </div>
          {data.recentActivity.length === 0 ? (
            <p className="text-sm text-slate-400 py-4">No recorded workspace activity yet.</p>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {data.recentActivity.slice(0, 6).map((act) => (
                <div key={act.id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                  <div className="min-w-0">
                    <div className="font-medium text-slate-200 truncate">{act.action}</div>
                    <div className="text-slate-400 truncate">
                      {act.userName} · {act.resourceType}
                    </div>
                  </div>
                  <span className="font-mono tabular-nums text-slate-500 shrink-0">
                    {act.createdAt.slice(11, 19)}Z
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
