import React, { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, FileText, X } from 'lucide-react';
import { api } from '../api';
import {
  EmptyState,
  FindingStatusText,
  LoadingRows,
  SecurityTooltip,
  SeverityText,
} from '../components/UiPrimitives';
import type {
  FindingDTO,
  FindingEventDTO,
  FindingStatus,
  ProjectDTO,
  RemediationNoteDTO,
  SeverityLevel,
} from '../../shared/types';

const SEVERITIES: SeverityLevel[] = ['Critical', 'High', 'Medium', 'Low', 'Informational'];
const STATUSES: FindingStatus[] = ['Open', 'In Review', 'Confirmed', 'False Positive', 'Accepted Risk', 'Resolved'];

export function FindingsPage({
  initialFilter,
  onGenerateReportFromSelected,
}: {
  initialFilter?: { severity?: SeverityLevel; status?: string; assessmentId?: string };
  onGenerateReportFromSelected?: (findingIds: string[]) => void;
}) {
  const [findings, setFindings] = useState<FindingDTO[]>([]);
  const [total, setTotal] = useState(0);
  const [projects, setProjects] = useState<ProjectDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState<string>(initialFilter?.severity || '');
  const [status, setStatus] = useState<string>(initialFilter?.status || '');
  const [projectId, setProjectId] = useState<string>('');
  const [assessmentId, setAssessmentId] = useState<string>(initialFilter?.assessmentId || '');
  const [sortBy, setSortBy] = useState<'severity' | 'lastDetectedAt' | 'firstDetectedAt' | 'title'>('severity');
  const [page, setPage] = useState(0);
  const pageSize = 25;

  // Selection & bulk update
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkStatus, setBulkStatus] = useState<FindingStatus>('In Review');
  const [updatingBulk, setUpdatingBulk] = useState(false);

  // Detail drawer
  const [detail, setDetail] = useState<{
    finding: FindingDTO;
    events: FindingEventDTO[];
    notes: RemediationNoteDTO[];
  } | null>(null);
  const [noteInput, setNoteInput] = useState('');
  const [savingNote, setSavingNote] = useState(false);

  useEffect(() => {
    setSeverity(initialFilter?.severity || '');
    setStatus(initialFilter?.status || '');
    setAssessmentId(initialFilter?.assessmentId || '');
    setPage(0);
  }, [initialFilter?.severity, initialFilter?.status, initialFilter?.assessmentId]);

  const loadFindings = async () => {
    setLoading(true);
    setError(null);
    try {
      const [fRes, pRes] = await Promise.all([
        api.listFindings({
          search,
          severity,
          status,
          projectId,
          assessmentId,
          sortBy,
          limit: pageSize,
          offset: page * pageSize,
        }),
        api.listProjects(),
      ]);
      setFindings(fRes.items);
      setTotal(fRes.total);
      setProjects(pRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load findings.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadFindings();
  }, [search, severity, status, projectId, assessmentId, sortBy, page]);

  const openDetail = async (id: string) => {
    try {
      const res = await api.getFinding(id);
      setDetail(res);
      setNoteInput('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load finding details.');
    }
  };

  const handleBulkUpdate = async () => {
    if (selectedIds.length === 0) return;
    setUpdatingBulk(true);
    try {
      await api.updateFindingsStatus(selectedIds, bulkStatus);
      setSelectedIds([]);
      await loadFindings();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bulk status update failed.');
    } finally {
      setUpdatingBulk(false);
    }
  };

  const handleSingleStatusChange = async (findingId: string, nextStatus: FindingStatus) => {
    try {
      await api.updateFindingsStatus([findingId], nextStatus);
      await openDetail(findingId);
      await loadFindings();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status update failed.');
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !noteInput.trim()) return;
    setSavingNote(true);
    try {
      await api.addFindingNote(detail.finding.id, noteInput.trim());
      setNoteInput('');
      await openDetail(detail.finding.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save note.');
    } finally {
      setSavingNote(false);
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-4">
      {/* Filters */}
      <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        <input
          type="search"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setPage(0);
          }}
          placeholder="Search title, file, CVE, CWE..."
          className="px-3 py-2 text-xs rounded-md border border-slate-700 bg-[#090D16] text-white placeholder:text-slate-500"
        />

        <select
          value={projectId}
          onChange={(e) => {
            setProjectId(e.target.value);
            setPage(0);
          }}
          className="px-3 py-2 text-xs rounded-md border border-slate-700 bg-[#090D16] text-white"
        >
          <option value="">All Projects</option>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>

        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(0);
          }}
          className="px-3 py-2 text-xs rounded-md border border-slate-700 bg-[#090D16] text-white"
        >
          <option value="">All Severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>

        <select
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setPage(0);
          }}
          className="px-3 py-2 text-xs rounded-md border border-slate-700 bg-[#090D16] text-white"
        >
          <option value="">All Statuses</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>

        <select
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
          className="px-3 py-2 text-xs rounded-md border border-slate-700 bg-[#090D16] text-white"
        >
          <option value="severity">Sort: Highest Severity</option>
          <option value="lastDetectedAt">Sort: Recently Detected</option>
          <option value="firstDetectedAt">Sort: First Detected</option>
          <option value="title">Sort: Title A-Z</option>
        </select>
      </div>

      {/* Bulk Action Bar */}
      {selectedIds.length > 0 && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs font-medium text-cyan-200">{selectedIds.length} finding(s) selected</span>
          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={bulkStatus}
              onChange={(e) => setBulkStatus(e.target.value as FindingStatus)}
              className="px-3 py-1.5 text-xs rounded border border-slate-700 bg-[#090D16] text-white"
            >
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  Set Status: {s}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={updatingBulk}
              onClick={handleBulkUpdate}
              className="px-3 py-1.5 text-xs font-semibold rounded bg-cyan-600 text-white hover:bg-cyan-500"
            >
              {updatingBulk ? 'Updating...' : 'Apply Status'}
            </button>
            {onGenerateReportFromSelected && (
              <button
                type="button"
                onClick={() => onGenerateReportFromSelected(selectedIds)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-slate-600 text-slate-100 hover:bg-slate-800"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Report Selected</span>
              </button>
            )}
          </div>
        </div>
      )}

      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">{error}</div>
      )}

      {loading ? (
        <LoadingRows count={6} />
      ) : findings.length === 0 ? (
        <EmptyState
          title="No Matching Findings"
          description="No security findings match your active filters. Run an assessment on a project or clear active filters."
          actionLabel={severity || status || projectId || assessmentId || search ? 'Clear Filters' : undefined}
          onAction={() => {
            setSearch('');
            setSeverity('');
            setStatus('');
            setProjectId('');
            setAssessmentId('');
          }}
        />
      ) : (
        <div className="rounded-lg border border-slate-800 bg-[#0F1623] overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-xs text-slate-400">
                <th className="py-3 px-3 w-10">
                  <input
                    type="checkbox"
                    aria-label="Select all findings on page"
                    checked={findings.length > 0 && findings.every((f) => selectedIds.includes(f.id))}
                    onChange={(e) => {
                      if (e.target.checked) setSelectedIds(findings.map((f) => f.id));
                      else setSelectedIds([]);
                    }}
                    className="accent-cyan-500"
                  />
                </th>
                <th className="py-3 px-3 font-medium">Severity</th>
                <th className="py-3 px-3 font-medium">Finding & Component</th>
                <th className="py-3 px-3 font-medium">Project</th>
                <th className="py-3 px-3 font-medium">Scanner</th>
                <th className="py-3 px-3 font-medium">Status</th>
                <th className="py-3 px-3 font-medium text-right">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {findings.map((f) => (
                <tr key={f.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 px-3">
                    <input
                      type="checkbox"
                      aria-label={`Select ${f.title}`}
                      checked={selectedIds.includes(f.id)}
                      onChange={(e) => {
                        setSelectedIds((prev) =>
                          e.target.checked ? [...prev, f.id] : prev.filter((id) => id !== f.id)
                        );
                      }}
                      className="accent-cyan-500"
                    />
                  </td>
                  <td className="py-3 px-3">
                    <SeverityText severity={f.severity} />
                  </td>
                  <td className="py-3 px-3 max-w-md">
                    <button
                      type="button"
                      onClick={() => openDetail(f.id)}
                      className="text-sm font-medium text-white hover:text-cyan-400 text-left transition-colors"
                    >
                      {f.title}
                    </button>
                    <div className="text-slate-400 font-mono truncate mt-0.5">
                      {f.affectedComponent}
                      {f.lineNumber ? `:${f.lineNumber}` : ''}
                      {f.cweReference ? ` · ${f.cweReference}` : ''}
                      {f.cveReference ? ` · ${f.cveReference}` : ''}
                      {f.epssScore !== null && f.epssScore !== undefined
                        ? ` · EPSS ${(f.epssScore * 100).toFixed(1)}%`
                        : ''}
                      {f.isKev ? ' · CISA KEV' : ''}
                    </div>
                  </td>
                  <td className="py-3 px-3 text-slate-300 whitespace-nowrap">{f.projectName}</td>
                  <td className="py-3 px-3 text-slate-400 whitespace-nowrap">
                    {f.scannerName}
                    {f.isDemo ? ' (Demo)' : ''}
                  </td>
                  <td className="py-3 px-3">
                    <FindingStatusText status={f.status} />
                  </td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {f.lastDetectedAt.slice(0, 10)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {/* Pagination */}
          <div className="px-4 py-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span className="font-mono tabular-nums">
              Showing {page * pageSize + 1}–{Math.min((page + 1) * pageSize, total)} of {total}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="p-1.5 rounded border border-slate-700 text-slate-300 disabled:opacity-40 hover:bg-slate-800"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <span className="font-mono tabular-nums">
                Page {page + 1} / {totalPages}
              </span>
              <button
                type="button"
                disabled={page + 1 >= totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="p-1.5 rounded border border-slate-700 text-slate-300 disabled:opacity-40 hover:bg-slate-800"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Finding Detail Slide-Over */}
      {detail && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/70" role="dialog" aria-modal="true">
          <div className="w-full max-w-2xl bg-[#0F1623] border-l border-slate-700 h-full overflow-y-auto p-6 space-y-6">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-3">
                  <SeverityText severity={detail.finding.severity} />
                  <span className="text-xs text-slate-400 font-mono">
                    <SecurityTooltip
                      term={`Fingerprint: ${detail.finding.fingerprint.slice(0, 12)}`}
                      explanation="Stable identifier derived from project, provider, rule, and location to deduplicate repeat findings across assessments."
                    />
                  </span>
                </div>
                <h3 className="mt-2 text-lg font-semibold text-white">{detail.finding.title}</h3>
                <div className="text-xs text-slate-400 mt-1">
                  {detail.finding.projectName} · {detail.finding.scannerName} · Confidence: {detail.finding.confidence}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setDetail(null)}
                aria-label="Close finding details"
                className="p-1.5 rounded text-slate-400 hover:text-white hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-3 pb-4 border-b border-slate-800">
              <label className="text-xs font-medium text-slate-300">Triage Status:</label>
              <select
                value={detail.finding.status}
                onChange={(e) => handleSingleStatusChange(detail.finding.id, e.target.value as FindingStatus)}
                className="px-3 py-1.5 text-xs rounded border border-slate-700 bg-[#090D16] text-white"
              >
                {STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
              {detail.finding.cweReference && (
                <span className="text-xs font-mono text-cyan-400">{detail.finding.cweReference}</span>
              )}
              {detail.finding.cveReference && (
                <span className="text-xs font-mono text-amber-400">{detail.finding.cveReference}</span>
              )}
              {detail.finding.epssScore !== null && detail.finding.epssScore !== undefined && (
                <span className="text-xs font-mono text-cyan-300">
                  EPSS {(detail.finding.epssScore * 100).toFixed(2)}%
                  {detail.finding.epssPercentile !== null && detail.finding.epssPercentile !== undefined
                    ? ` (${(detail.finding.epssPercentile * 100).toFixed(0)}th pctl)`
                    : ''}
                </span>
              )}
              {detail.finding.isKev && (
                <span className="text-xs font-mono text-rose-400">
                  CISA KEV{detail.finding.kevDueDate ? ` · Due ${detail.finding.kevDueDate}` : ''}
                </span>
              )}
            </div>

            <div className="space-y-4 text-sm">
              <div>
                <div className="text-xs font-medium text-slate-400 mb-1">Affected Component</div>
                <div className="font-mono text-xs bg-[#090D16] border border-slate-800 rounded p-2.5 text-slate-200">
                  {detail.finding.affectedComponent}
                  {detail.finding.lineNumber ? ` (line ${detail.finding.lineNumber})` : ''}
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-400 mb-1">Description</div>
                <p className="text-slate-200 leading-relaxed">{detail.finding.description}</p>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-400 mb-1">Technical Evidence</div>
                <pre className="font-mono text-xs bg-[#090D16] border border-slate-800 rounded p-3 text-slate-200 overflow-x-auto whitespace-pre-wrap">
                  {detail.finding.technicalEvidence}
                </pre>
              </div>

              <div>
                <div className="text-xs font-medium text-teal-400 mb-1">Remediation Guidance</div>
                <p className="text-slate-200 leading-relaxed">{detail.finding.remediationGuidance}</p>
              </div>
            </div>

            {/* Remediation Notes */}
            <div className="border-t border-slate-800 pt-5 space-y-3">
              <h4 className="text-sm font-semibold text-white">Remediation Notes ({detail.notes.length})</h4>
              <form onSubmit={handleAddNote} className="flex gap-2">
                <input
                  type="text"
                  required
                  value={noteInput}
                  onChange={(e) => setNoteInput(e.target.value)}
                  placeholder="Document remediation PR, compensating control, or triage rationale..."
                  className="flex-1 px-3 py-2 text-xs rounded-md border border-slate-700 bg-[#090D16] text-white"
                />
                <button
                  type="submit"
                  disabled={savingNote}
                  className="px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 whitespace-nowrap"
                >
                  {savingNote ? 'Saving...' : 'Add Note'}
                </button>
              </form>
              <div className="space-y-2">
                {detail.notes.map((n) => (
                  <div key={n.id} className="rounded border border-slate-800 bg-[#090D16] p-3 text-xs">
                    <div className="flex justify-between text-slate-400 mb-1">
                      <span className="font-medium text-slate-200">{n.authorName}</span>
                      <span className="font-mono">{n.createdAt.slice(0, 19)}Z</span>
                    </div>
                    <p className="text-slate-300">{n.content}</p>
                  </div>
                ))}
              </div>
            </div>

            {/* Audit History */}
            <div className="border-t border-slate-800 pt-5 space-y-2">
              <h4 className="text-sm font-semibold text-white">Status History</h4>
              <div className="divide-y divide-slate-800/80 text-xs">
                {detail.events.map((ev) => (
                  <div key={ev.id} className="py-2 flex items-center justify-between gap-3">
                    <span className="text-slate-300">
                      {ev.actorName} · {ev.eventType}
                      {ev.oldValue ? ` (${ev.oldValue} -> ${ev.newValue})` : ev.newValue ? ` (${ev.newValue})` : ''}
                    </span>
                    <span className="font-mono text-slate-500">{ev.createdAt.slice(0, 19)}Z</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
