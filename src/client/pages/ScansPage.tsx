import React, { useEffect, useState } from 'react';
import { GitCompare, Play, Plus, StopCircle, Trash2 } from 'lucide-react';
import { api, getAuthToken } from '../api';
import { EmptyState, LoadingRows, SeverityText } from '../components/UiPrimitives';
import type {
  AssessmentDTO,
  FindingDTO,
  ProjectDTO,
  ScannerInfoDTO,
  TestingCategory,
  WorkspaceDTO,
} from '../../shared/types';

function modeLabel(mode: string): string {
  if (mode === 'active_scan') return 'Active API Scan';
  if (mode === 'finding_retrieval') return 'Findings Retrieval';
  if (mode === 'vuln_intelligence') return 'Intelligence Lookup';
  return mode;
}

export function ScansPage({
  preselectedProjectId,
  workspaceRole,
  onViewFindingsForAssessment,
}: {
  preselectedProjectId?: string | null;
  workspaceRole: WorkspaceDTO['role'];
  onViewFindingsForAssessment: (assessmentId: string) => void;
}) {
  const [tab, setTab] = useState<'assessments' | 'compare'>('assessments');
  const [assessments, setAssessments] = useState<AssessmentDTO[]>([]);
  const [projects, setProjects] = useState<ProjectDTO[]>([]);
  const [scanners, setScanners] = useState<ScannerInfoDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deletingAssessmentId, setDeletingAssessmentId] = useState<string | null>(null);
  const [clearingHistory, setClearingHistory] = useState(false);

  // Create Assessment Modal
  const [wizardOpen, setWizardOpen] = useState(false);
  const [projId, setProjId] = useState(preselectedProjectId || '');
  const [scanName, setScanName] = useState('');
  const [selectedScannerIds, setSelectedScannerIds] = useState<string[]>([]);
  const [cveQueryInput, setCveQueryInput] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [wizardError, setWizardError] = useState<string | null>(null);

  // Comparison state
  const [compareProjectId, setCompareProjectId] = useState('');
  const [baselineId, setBaselineId] = useState('');
  const [currentId, setCurrentId] = useState('');
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [comparison, setComparison] = useState<{
    baseline: AssessmentDTO;
    current: AssessmentDTO;
    summary: { newCount: number; fixedCount: number; persistentCount: number; changedCount: number };
    newFindings: FindingDTO[];
    fixedFindings: FindingDTO[];
    persistentFindings: FindingDTO[];
    changedFindings: Array<{ finding: FindingDTO; previousSeverity: string; currentSeverity: string }>;
    caveats: string[];
  } | null>(null);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [aRes, pRes, sRes] = await Promise.all([
        api.listAssessments(),
        api.listProjects(),
        api.listScanners(false),
      ]);
      setAssessments(aRes.items);
      setProjects(pRes.items);
      setScanners(sRes.items);
      if (!projId && pRes.items[0]) setProjId(pRes.items[0].id);
      if (!compareProjectId && pRes.items[0]) setCompareProjectId(pRes.items[0].id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load assessments.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  useEffect(() => {
    if (preselectedProjectId) setProjId(preselectedProjectId);
  }, [preselectedProjectId]);

  useEffect(() => {
    const active = assessments.filter((a) => a.status === 'queued' || a.status === 'running');
    if (active.length === 0) return;

    const token = getAuthToken();
    if (!token) return;

    const controller = new AbortController();

    for (const a of active) {
      void (async () => {
        try {
          const res = await fetch(`/api/v1/assessments/${encodeURIComponent(a.id)}/stream`, {
            headers: { Authorization: `Bearer ${token}`, Accept: 'text/event-stream' },
            signal: controller.signal,
          });
          if (!res.ok || !res.body) return;
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = '';
          while (!controller.signal.aborted) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const blocks = buffer.split('\n\n');
            buffer = blocks.pop() || '';
            for (const block of blocks) {
              for (const line of block.split('\n')) {
                if (line.startsWith('data: ')) {
                  try {
                    const updated = JSON.parse(line.slice(6)) as AssessmentDTO;
                    setAssessments((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
                  } catch {
                    // ignore malformed SSE chunk
                  }
                }
              }
            }
          }
        } catch {
          // stream aborted or serverless fallback will poll
        }
      })();
    }

    const pollTimer = setInterval(() => {
      for (const a of active) {
        void api
          .getAssessment(a.id)
          .then((res) => {
            setAssessments((prev) => prev.map((item) => (item.id === res.assessment.id ? res.assessment : item)));
          })
          .catch(() => {
            // ignore transient polling error
          });
      }
    }, 3000);

    return () => {
      controller.abort();
      clearInterval(pollTimer);
    };
  }, [assessments.map((a) => `${a.id}:${a.status}`).join(',')]);

  const selectedProject = projects.find((p) => p.id === projId);
  const availableScannersForProject = scanners.filter(
    (s) =>
      (s.status === 'Available' || s.status === 'Connected') &&
      (!selectedProject || s.supportedProjectTypes.includes(selectedProject.projectType))
  );

  const needsCveInput = selectedScannerIds.includes('epss') || selectedScannerIds.includes('kev');

  const openWizard = () => {
    setWizardError(null);
    setAuthorized(false);
    setCveQueryInput('');
    const defaultProj = projects.find((p) => p.id === (projId || projects[0]?.id));
    if (defaultProj) {
      setProjId(defaultProj.id);
      setScanName(`${defaultProj.name} API Assessment`);
      const compatible = scanners
        .filter(
          (s) =>
            (s.status === 'Available' || s.status === 'Connected') &&
            s.supportedProjectTypes.includes(defaultProj.projectType)
        )
        .map((s) => s.id);
      setSelectedScannerIds(compatible.slice(0, 2));
    }
    setWizardOpen(true);
  };

  const handleStartAssessment = async (e: React.FormEvent) => {
    e.preventDefault();
    setWizardError(null);
    setSubmitting(true);
    try {
      const chosenScanners = scanners.filter((s) => selectedScannerIds.includes(s.id));
      const categories = Array.from(new Set(chosenScanners.map((s) => s.category))) as TestingCategory[];
      const parsedCves = cveQueryInput
        .split(/[,\s]+/)
        .map((c) => c.trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c));

      const res = await api.startAssessment({
        projectId: projId,
        name: scanName.trim(),
        categories,
        scannerIds: selectedScannerIds,
        authorizationConfirmed: authorized,
        configuration: parsedCves.length > 0 ? { cves: parsedCves } : undefined,
      });
      setAssessments((prev) => [res.assessment, ...prev]);
      setWizardOpen(false);
    } catch (err) {
      setWizardError(err instanceof Error ? err.message : 'Unable to start assessment.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCancelScan = async (id: string) => {
    try {
      const res = await api.cancelAssessment(id);
      setAssessments((prev) => prev.map((a) => (a.id === id ? res.assessment : a)));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to cancel assessment.');
    }
  };


  const handleDeleteAssessment = async (assessment: AssessmentDTO) => {
    if (!window.confirm(`Delete "${assessment.name}" from assessment history? Its findings and existing reports will be preserved.`)) return;
    setError(null);
    setDeletingAssessmentId(assessment.id);
    try {
      await api.deleteAssessment(assessment.id);
      setAssessments((prev) => prev.filter((item) => item.id !== assessment.id));
      setComparison((prev) =>
        prev && (prev.baseline.id === assessment.id || prev.current.id === assessment.id) ? null : prev
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete assessment.');
    } finally {
      setDeletingAssessmentId(null);
    }
  };

  const handleClearHistory = async () => {
    const finishedCount = assessments.filter((a) => a.status !== 'queued' && a.status !== 'running').length;
    if (finishedCount === 0) return;
    if (!window.confirm(`Clear all ${finishedCount} completed/finished assessment records from history? Findings and existing reports will be preserved. Running assessments will remain.`)) return;
    setError(null);
    setClearingHistory(true);
    try {
      const result = await api.clearAssessmentHistory();
      setAssessments((prev) => prev.filter((item) => item.status === 'queued' || item.status === 'running'));
      setComparison(null);
      if (result.activeCount > 0) {
        setError(`Cleared ${result.deletedCount} history records. ${result.activeCount} running assessment(s) were kept.`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to clear assessment history.');
    } finally {
      setClearingHistory(false);
    }
  };

  const handleRunCompare = async (e: React.FormEvent) => {
    e.preventDefault();
    setCompareError(null);
    setComparing(true);
    try {
      const res = await api.compareAssessments(baselineId, currentId);
      setComparison(res.comparison);
    } catch (err) {
      setCompareError(err instanceof Error ? err.message : 'Unable to compare assessments.');
      setComparison(null);
    } finally {
      setComparing(false);
    }
  };

  const projectAssessments = assessments.filter((a) => a.projectId === compareProjectId);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-1 bg-[#0F1623] border border-slate-800 rounded-md">
          <button
            type="button"
            onClick={() => setTab('assessments')}
            className={`px-4 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              tab === 'assessments' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Assessments ({assessments.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('compare')}
            className={`inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              tab === 'compare' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <GitCompare className="w-3.5 h-3.5" />
            <span>Compare Assessments</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {tab === 'assessments' && (workspaceRole === 'owner' || workspaceRole === 'admin') && assessments.some((a) => a.status !== 'queued' && a.status !== 'running') && (
            <button
              type="button"
              onClick={() => void handleClearHistory()}
              disabled={clearingHistory}
              className="inline-flex items-center gap-2 px-3 py-2 text-xs font-medium rounded-md border border-rose-500/40 text-rose-300 hover:bg-rose-500/10 disabled:opacity-50 whitespace-nowrap"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>{clearingHistory ? 'Clearing...' : 'Clear History'}</span>
            </button>
          )}
          <button
            type="button"
            onClick={openWizard}
            disabled={projects.length === 0}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
          >
            <Plus className="w-4 h-4" />
            <span>New Assessment / Lookup</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">{error}</div>
      )}

      {tab === 'assessments' ? (
        loading ? (
          <LoadingRows count={5} />
        ) : assessments.length === 0 ? (
          <EmptyState
            title="No Security Assessments Yet"
            description={
              projects.length === 0
                ? 'Create a project and upload a ZIP archive or connect an API provider first.'
                : 'Select a project, choose connected API providers or vulnerability intelligence feeds, confirm authorization, and start.'
            }
            actionLabel={projects.length > 0 ? 'Start First Assessment' : undefined}
            onAction={projects.length > 0 ? openWizard : undefined}
          />
        ) : (
          <div className="space-y-3">
            {assessments.map((a) => {
              const isRunning = a.status === 'queued' || a.status === 'running';
              return (
                <div key={a.id} className="rounded-lg border border-slate-800 bg-[#0F1623] p-5">
                  <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <h3 className="text-sm font-semibold text-white">{a.name}</h3>
                        <span className="text-xs text-slate-400">
                          {a.projectName} · {modeLabel(a.executionMode)} · {a.assessmentType}
                          {a.isDemo ? ' · DEMO' : ''}
                        </span>
                      </div>
                      <div className="mt-1 text-xs text-slate-400 font-mono">
                        Authorized by {a.authorizedBy} · Started {a.createdAt.slice(0, 19)}Z
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 shrink-0">
                      <span
                        className={`text-xs font-mono font-medium ${
                          a.status === 'completed'
                            ? 'text-teal-400'
                            : a.status === 'failed' || a.status === 'cancelled'
                            ? 'text-rose-400'
                            : a.status === 'partially_completed'
                            ? 'text-amber-400'
                            : 'text-cyan-400'
                        }`}
                      >
                        {a.status} ({a.progressPercent}%)
                      </span>

                      {isRunning ? (
                        <button
                          type="button"
                          onClick={() => handleCancelScan(a.id)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-rose-500/40 text-rose-300 hover:bg-rose-500/10"
                        >
                          <StopCircle className="w-3.5 h-3.5" />
                          <span>Cancel</span>
                        </button>
                      ) : (
                        <>
                          <button
                            type="button"
                            onClick={() => onViewFindingsForAssessment(a.id)}
                            className="px-3 py-1.5 text-xs font-medium rounded border border-slate-700 text-slate-200 hover:bg-slate-800"
                          >
                            View Findings ({a.summary.totalFindings})
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteAssessment(a)}
                            disabled={deletingAssessmentId === a.id}
                            title="Delete this assessment from history; preserve findings and reports"
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-rose-500/40 text-rose-300 hover:bg-rose-500/10 disabled:opacity-50"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            <span>{deletingAssessmentId === a.id ? 'Deleting...' : 'Delete'}</span>
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {isRunning && (
                    <div className="mt-3 h-1.5 w-full rounded bg-slate-800 overflow-hidden">
                      <div
                        className="h-full bg-cyan-500 transition-all duration-300"
                        style={{ width: `${a.progressPercent}%` }}
                      />
                    </div>
                  )}

                  {a.scanners.length > 0 && (
                    <div className="mt-4 pt-3 border-t border-slate-800/80 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-xs">
                      {a.scanners.map((sc) => (
                        <div key={sc.scannerId} className="flex items-center justify-between gap-2 px-3 py-2 rounded bg-[#090D16] border border-slate-800/80">
                          <span className="text-slate-200 truncate">
                            {sc.scannerName}
                            {sc.remoteScanId ? ` (${sc.remoteScanId.slice(0, 10)})` : ''}
                          </span>
                          <span className="font-mono text-slate-400 shrink-0">
                            {sc.statusLabel || sc.status} · {sc.findingsCount}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}

                  {a.scanners.some((sc) => sc.errorMessage) && (
                    <div className="mt-2.5 space-y-1 text-xs">
                      {a.scanners
                        .filter((sc) => sc.errorMessage)
                        .map((sc) => {
                          const skipped = sc.statusLabel === 'Skipped';
                          const message = skipped
                            ? sc.errorMessage!.replace(/^Skipped:\s*/, '')
                            : sc.errorMessage;
                          return (
                            <p key={sc.scannerId} className={skipped ? 'text-slate-400' : 'text-rose-300'}>
                              {sc.scannerName}: {skipped ? 'Skipped — ' : ''}{message}
                            </p>
                          );
                        })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )
      ) : (
        /* SCAN COMPARISON TAB */
        <div className="space-y-5">
          <form onSubmit={handleRunCompare} className="rounded-lg border border-slate-800 bg-[#0F1623] p-5 grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Project</label>
              <select
                value={compareProjectId}
                onChange={(e) => {
                  setCompareProjectId(e.target.value);
                  setBaselineId('');
                  setCurrentId('');
                  setComparison(null);
                }}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
              >
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Baseline Assessment</label>
              <select
                required
                value={baselineId}
                onChange={(e) => setBaselineId(e.target.value)}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
              >
                <option value="">Select baseline...</option>
                {projectAssessments.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.createdAt.slice(0, 10)})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Target Assessment</label>
              <select
                required
                value={currentId}
                onChange={(e) => setCurrentId(e.target.value)}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
              >
                <option value="">Select target...</option>
                {projectAssessments.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.createdAt.slice(0, 10)})
                  </option>
                ))}
              </select>
            </div>
            <button
              type="submit"
              disabled={comparing || !baselineId || !currentId}
              className="px-4 py-2 text-sm font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 disabled:opacity-50"
            >
              {comparing ? 'Comparing...' : 'Compare Assessments'}
            </button>
          </form>

          {compareError && (
            <div className="rounded border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">{compareError}</div>
          )}

          {comparison && (
            <div className="space-y-4">
              {comparison.caveats.length > 0 && (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-200 space-y-1">
                  <div className="font-semibold">Provider Completeness Notice</div>
                  {comparison.caveats.map((c, idx) => (
                    <div key={idx}>• {c}</div>
                  ))}
                </div>
              )}

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-4">
                  <div className="text-xs text-rose-300">New Findings</div>
                  <div className="mt-1 text-2xl font-mono tabular-nums font-semibold text-rose-400">
                    {comparison.summary.newCount}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-4">
                  <div className="text-xs text-teal-300">Fixed / Not Re-detected</div>
                  <div className="mt-1 text-2xl font-mono tabular-nums font-semibold text-teal-400">
                    {comparison.summary.fixedCount}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-4">
                  <div className="text-xs text-slate-400">Persistent</div>
                  <div className="mt-1 text-2xl font-mono tabular-nums font-semibold text-slate-200">
                    {comparison.summary.persistentCount}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-4">
                  <div className="text-xs text-amber-300">Severity Changed</div>
                  <div className="mt-1 text-2xl font-mono tabular-nums font-semibold text-amber-400">
                    {comparison.summary.changedCount}
                  </div>
                </div>
              </div>

              {(
                [
                  ['New Findings', comparison.newFindings],
                  ['Fixed Findings', comparison.fixedFindings],
                  ['Persistent Findings', comparison.persistentFindings],
                ] as const
              ).map(([title, list]) => (
                <div key={title} className="rounded-lg border border-slate-800 bg-[#0F1623] p-5">
                  <h4 className="text-sm font-semibold text-white mb-3">
                    {title} ({list.length})
                  </h4>
                  {list.length === 0 ? (
                    <p className="text-xs text-slate-400">None in this category.</p>
                  ) : (
                    <div className="divide-y divide-slate-800/80 text-xs">
                      {list.map((f) => (
                        <div key={f.id} className="py-2.5 flex items-center justify-between gap-4">
                          <div className="min-w-0">
                            <div className="font-medium text-slate-200 truncate">{f.title}</div>
                            <div className="text-slate-400 font-mono truncate">
                              {f.affectedComponent} · Fingerprint: {f.fingerprint.slice(0, 12)}
                            </div>
                          </div>
                          <SeverityText severity={f.severity} />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Assessment Creation Wizard Modal */}
      {wizardOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true">
          <div className="w-full max-w-2xl rounded-lg border border-slate-700 bg-[#0F1623] p-6 max-h-[90vh] overflow-y-auto">
            <h3 className="text-base font-semibold text-white">Orchestrate API Assessment or Intelligence Lookup</h3>
            <p className="text-xs text-slate-400 mt-1">
              Only connected API providers and verified public intelligence feeds compatible with the selected project type are selectable.
            </p>
            <form onSubmit={handleStartAssessment} className="mt-4 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Project</label>
                  <select
                    value={projId}
                    onChange={(e) => {
                      const nextId = e.target.value;
                      setProjId(nextId);
                      const p = projects.find((item) => item.id === nextId);
                      if (p) setScanName(`${p.name} API Assessment`);
                      setSelectedScannerIds([]);
                    }}
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  >
                    {projects.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.projectType})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Assessment Name</label>
                  <input
                    type="text"
                    required
                    minLength={2}
                    value={scanName}
                    onChange={(e) => setScanName(e.target.value)}
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-2">
                  Connected API Providers & Intelligence Feeds for {selectedProject?.projectType || 'Project'}
                </label>
                {availableScannersForProject.length === 0 ? (
                  <div className="rounded border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
                    No connected API providers or intelligence feeds are available for project type "{selectedProject?.projectType}". Connect credentials in Integrations or check Provider Registry.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    {availableScannersForProject.map((s) => {
                      const checked = selectedScannerIds.includes(s.id);
                      return (
                        <label
                          key={s.id}
                          className={`flex items-start gap-2.5 p-3 rounded-md border cursor-pointer transition-colors ${
                            checked
                              ? 'border-cyan-500/60 bg-cyan-500/10'
                              : 'border-slate-800 bg-[#090D16] hover:border-slate-700'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              setSelectedScannerIds((prev) =>
                                e.target.checked ? [...prev, s.id] : prev.filter((id) => id !== s.id)
                              );
                            }}
                            className="mt-0.5 accent-cyan-500"
                          />
                          <div className="text-xs">
                            <div className="font-medium text-white">{s.name}</div>
                            <div className="text-slate-400">
                              {s.category} · {modeLabel(s.capabilityMode)}
                            </div>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>

              {needsCveInput && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    CVE Identifiers for EPSS / KEV Lookup (optional if project already has CVE findings)
                  </label>
                  <input
                    type="text"
                    value={cveQueryInput}
                    onChange={(e) => setCveQueryInput(e.target.value)}
                    placeholder="CVE-2021-44228, CVE-2023-44487"
                    className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-700 bg-[#090D16] text-white"
                  />
                </div>
              )}

              <label className="flex items-start gap-2.5 p-3 rounded-md border border-slate-800 bg-[#090D16] cursor-pointer">
                <input
                  type="checkbox"
                  checked={authorized}
                  onChange={(e) => setAuthorized(e.target.checked)}
                  className="mt-0.5 accent-cyan-500"
                />
                <span className="text-xs text-slate-300 leading-relaxed">
                  I confirm that I own or have explicit written authorization to orchestrate API scans or retrieve security findings for this project scope.
                </span>
              </label>

              {wizardError && (
                <div className="rounded border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
                  {wizardError}
                </div>
              )}

              <div className="flex justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setWizardOpen(false)}
                  className="px-4 py-2 text-xs font-medium text-slate-300 border border-slate-700 rounded-md hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting || !authorized || selectedScannerIds.length === 0}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{submitting ? 'Submitting...' : 'Start Execution'}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
