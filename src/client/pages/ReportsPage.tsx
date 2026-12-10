import React, { useEffect, useState } from 'react';
import { Download, Eye, FileText, Plus, X } from 'lucide-react';
import { api } from '../api';
import { EmptyState, LoadingRows } from '../components/UiPrimitives';
import type { AssessmentDTO, ProjectDTO, ReportDTO, ReportFormat, ReportScopeType } from '../../shared/types';

export function ReportsPage({ preselectedFindingIds }: { preselectedFindingIds?: string[] }) {
  const [reports, setReports] = useState<ReportDTO[]>([]);
  const [projects, setProjects] = useState<ProjectDTO[]>([]);
  const [assessments, setAssessments] = useState<AssessmentDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Create form modal
  const [createOpen, setCreateOpen] = useState(Boolean(preselectedFindingIds?.length));
  const [title, setTitle] = useState(
    preselectedFindingIds?.length ? 'Selected Findings Security Report' : 'Workspace Security Posture Report'
  );
  const [scopeType, setScopeType] = useState<ReportScopeType>(
    preselectedFindingIds?.length ? 'selected_findings' : 'workspace_posture'
  );
  const [projectId, setProjectId] = useState('');
  const [selectedAssessmentIds, setSelectedAssessmentIds] = useState<string[]>([]);
  const [generating, setGenerating] = useState(false);

  // Preview modal
  const [preview, setPreview] = useState<Awaited<ReturnType<typeof api.previewReport>>['payload'] | null>(null);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [rRes, pRes, aRes] = await Promise.all([api.listReports(), api.listProjects(), api.listAssessments()]);
      setReports(rRes.items);
      setProjects(pRes.items);
      setAssessments(aRes.items);
      if (pRes.items[0] && !projectId) setProjectId(pRes.items[0].id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load reports.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    setError(null);
    try {
      const res = await api.createReport({
        title: title.trim(),
        scopeType,
        projectId: scopeType === 'project' || scopeType === 'assessment' ? projectId || null : null,
        assessmentIds:
          scopeType === 'assessment' || scopeType === 'multi_assessment' ? selectedAssessmentIds : undefined,
        findingIds: scopeType === 'selected_findings' ? preselectedFindingIds : undefined,
      });
      setReports((prev) => [res.report, ...prev]);
      setCreateOpen(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate report.');
    } finally {
      setGenerating(false);
    }
  };

  const handleOpenPreview = async (id: string) => {
    try {
      const res = await api.previewReport(id);
      setPreview(res.payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load preview.');
    }
  };

  const handleDownload = async (report: ReportDTO, format: ReportFormat) => {
    try {
      await api.downloadReport(report.id, format, report.title);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed.');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">Security Reports & Exports</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Generate audit-ready reports with automatic secret redaction and export to PDF, JSON, Markdown, or CSV.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setCreateOpen(true)}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 whitespace-nowrap"
        >
          <Plus className="w-4 h-4" />
          <span>Generate Report</span>
        </button>
      </div>

      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">{error}</div>
      )}

      {loading ? (
        <LoadingRows count={4} />
      ) : reports.length === 0 ? (
        <EmptyState
          title="No Reports Generated Yet"
          description="Create a security report for a project, assessment, or the entire workspace and export it as PDF, JSON, Markdown, or CSV."
          actionLabel="Generate First Report"
          onAction={() => setCreateOpen(true)}
        />
      ) : (
        <div className="space-y-3">
          {reports.map((r) => (
            <div key={r.id} className="rounded-lg border border-slate-800 bg-[#0F1623] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2.5">
                  <FileText className="w-4 h-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-white">{r.title}</h3>
                  {r.isDemo && <span className="text-xs text-amber-400 font-mono">DEMO</span>}
                </div>
                <div className="mt-1 text-xs text-slate-400 font-mono tabular-nums">
                  Scope: {r.scopeType} · {r.summary.totalFindings} findings ({r.summary.critical} Crit, {r.summary.high} High) · Created {r.createdAt.slice(0, 10)} by {r.createdByName}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => handleOpenPreview(r.id)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-slate-700 text-slate-200 hover:bg-slate-800"
                >
                  <Eye className="w-3.5 h-3.5" />
                  <span>Preview</span>
                </button>
                {(['pdf', 'markdown', 'json', 'csv'] as ReportFormat[]).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    onClick={() => handleDownload(r, fmt)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-mono uppercase rounded border border-slate-700 text-cyan-300 hover:bg-slate-800"
                  >
                    <Download className="w-3 h-3" />
                    <span>{fmt}</span>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Create Report Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true">
          <div className="w-full max-w-lg rounded-lg border border-slate-700 bg-[#0F1623] p-6">
            <h3 className="text-base font-semibold text-white">Generate Security Report</h3>
            <form onSubmit={handleGenerate} className="mt-4 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Report Title</label>
                <input
                  type="text"
                  required
                  minLength={3}
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Report Scope</label>
                <select
                  value={scopeType}
                  onChange={(e) => setScopeType(e.target.value as ReportScopeType)}
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                >
                  <option value="workspace_posture">Overall Workspace Security Posture</option>
                  <option value="project">Individual Project</option>
                  <option value="assessment">Individual Assessment</option>
                  <option value="multi_assessment">Multiple Assessments</option>
                  {preselectedFindingIds?.length ? (
                    <option value="selected_findings">Selected Findings ({preselectedFindingIds.length})</option>
                  ) : null}
                </select>
              </div>

              {scopeType === 'project' && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Project</label>
                  <select
                    required
                    value={projectId}
                    onChange={(e) => setProjectId(e.target.value)}
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  >
                    {projects.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {(scopeType === 'assessment' || scopeType === 'multi_assessment') && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Select Assessment(s)</label>
                  <div className="max-h-40 overflow-y-auto space-y-1.5 border border-slate-800 rounded p-2.5 bg-[#090D16]">
                    {assessments.map((a) => (
                      <label key={a.id} className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
                        <input
                          type={scopeType === 'assessment' ? 'radio' : 'checkbox'}
                          name="report-assessment"
                          checked={selectedAssessmentIds.includes(a.id)}
                          onChange={(e) => {
                            if (scopeType === 'assessment') {
                              setSelectedAssessmentIds([a.id]);
                              setProjectId(a.projectId);
                            } else {
                              setSelectedAssessmentIds((prev) =>
                                e.target.checked ? [...prev, a.id] : prev.filter((id) => id !== a.id)
                              );
                            }
                          }}
                          className="accent-cyan-500"
                        />
                        <span>
                          {a.name} ({a.projectName})
                        </span>
                      </label>
                    ))}
                  </div>
                </div>
              )}

              <div className="flex justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="px-4 py-2 text-xs font-medium text-slate-300 border border-slate-700 rounded-md hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={generating}
                  className="px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500"
                >
                  {generating ? 'Generating...' : 'Generate Report'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Preview Modal */}
      {preview && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4" role="dialog" aria-modal="true">
          <div className="w-full max-w-3xl rounded-lg border border-slate-700 bg-[#0F1623] max-h-[90vh] overflow-y-auto p-6 space-y-5">
            <div className="flex items-start justify-between border-b border-slate-800 pb-4">
              <div>
                <h3 className="text-lg font-semibold text-white">{preview.title}</h3>
                <div className="text-xs text-slate-400 font-mono mt-1">
                  Workspace: {preview.workspaceName} · Generated: {preview.generatedAt.slice(0, 19)}Z
                </div>
              </div>
              <button type="button" onClick={() => setPreview(null)} className="text-slate-400 hover:text-white p-1">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-2">
              <h4 className="text-sm font-semibold text-white">Executive Summary</h4>
              <p className="text-sm text-slate-300 leading-relaxed">{preview.executiveSummary}</p>
              <div className="grid grid-cols-5 gap-2 pt-2 text-center font-mono tabular-nums text-xs">
                <div className="p-2 rounded bg-[#090D16] border border-slate-800">
                  <div className="text-rose-400 font-semibold">{preview.summary.critical}</div>
                  <div className="text-slate-400">Critical</div>
                </div>
                <div className="p-2 rounded bg-[#090D16] border border-slate-800">
                  <div className="text-amber-400 font-semibold">{preview.summary.high}</div>
                  <div className="text-slate-400">High</div>
                </div>
                <div className="p-2 rounded bg-[#090D16] border border-slate-800">
                  <div className="text-yellow-300 font-semibold">{preview.summary.medium}</div>
                  <div className="text-slate-400">Medium</div>
                </div>
                <div className="p-2 rounded bg-[#090D16] border border-slate-800">
                  <div className="text-cyan-300 font-semibold">{preview.summary.low}</div>
                  <div className="text-slate-400">Low</div>
                </div>
                <div className="p-2 rounded bg-[#090D16] border border-slate-800">
                  <div className="text-slate-300 font-semibold">{preview.summary.informational}</div>
                  <div className="text-slate-400">Info</div>
                </div>
              </div>
            </div>

            <div className="space-y-3">
              <h4 className="text-sm font-semibold text-white">Findings ({preview.findings.length})</h4>
              {preview.findings.slice(0, 20).map((f) => (
                <div key={f.id} className="rounded border border-slate-800 bg-[#090D16] p-3.5 text-xs space-y-1.5">
                  <div className="font-semibold text-white">
                    [{f.severity}] {f.title}
                  </div>
                  <div className="font-mono text-slate-400">
                    {f.affectedComponent}
                    {f.lineNumber ? `:${f.lineNumber}` : ''} · {f.scannerName}
                  </div>
                  <p className="text-slate-300">{f.description}</p>
                  <p className="text-teal-300">Remediation: {f.remediationGuidance}</p>
                </div>
              ))}
            </div>

            <div className="border-t border-slate-800 pt-4 text-xs text-slate-400 space-y-1">
              <div className="font-semibold text-slate-200">Assessment Limitations & Conclusion</div>
              {preview.limitations.map((l, idx) => (
                <p key={idx}>• {l}</p>
              ))}
              <p className="pt-2 text-slate-200">{preview.conclusion}</p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
