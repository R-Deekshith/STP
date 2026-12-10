import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  Edit3,
  FileArchive,
  FolderOpen,
  Play,
  Plus,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import { api } from '../api';
import { ConfirmModal, EmptyState, LoadingRows, SeverityText } from '../components/UiPrimitives';
import type { AssessmentDTO, FindingDTO, ProjectDTO, ProjectFileDTO, ProjectType } from '../../shared/types';

const PROJECT_TYPES: ProjectType[] = [
  'Source Code',
  'Web Application',
  'API',
  'Infrastructure',
  'Container',
  'TLS/SSL Target',
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ProjectsPage({
  selectedProjectId,
  onSelectProject,
  onStartScanForProject,
}: {
  selectedProjectId: string | null;
  onSelectProject: (id: string | null) => void;
  onStartScanForProject: (projectId: string) => void;
}) {
  const [projects, setProjects] = useState<ProjectDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');

  // Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ProjectDTO | null>(null);
  const [formName, setFormName] = useState('');
  const [formDesc, setFormDesc] = useState('');
  const [formType, setFormType] = useState<ProjectType>('Source Code');
  const [formRepoUrl, setFormRepoUrl] = useState('');
  const [formBranch, setFormBranch] = useState('main');
  const [formTargetUrl, setFormTargetUrl] = useState('');
  const [formScopeNotes, setFormScopeNotes] = useState('');
  const [formAllowlist, setFormAllowlist] = useState('');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // Delete confirm
  const [deleteTarget, setDeleteTarget] = useState<ProjectDTO | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Project Detail state
  const [detail, setDetail] = useState<{
    project: ProjectDTO;
    files: ProjectFileDTO[];
    assessments: AssessmentDTO[];
    findings: FindingDTO[];
  } | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // ZIP upload state
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadProgress, setUploadProgress] = useState<number>(0);
  const [uploading, setUploading] = useState(false);
  const [uploadStatus, setUploadStatus] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  const loadProjects = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listProjects();
      setProjects(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch projects.');
    } finally {
      setLoading(false);
    }
  };

  const loadDetail = async (id: string) => {
    setDetailLoading(true);
    try {
      const res = await api.getProject(id);
      setDetail(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load project details.');
      onSelectProject(null);
    } finally {
      setDetailLoading(false);
    }
  };

  useEffect(() => {
    void loadProjects();
  }, []);

  useEffect(() => {
    if (selectedProjectId) {
      void loadDetail(selectedProjectId);
      setUploadStatus(null);
      setSelectedFile(null);
    } else {
      setDetail(null);
    }
  }, [selectedProjectId]);

  const openCreateModal = () => {
    setEditing(null);
    setFormName('');
    setFormDesc('');
    setFormType('Source Code');
    setFormRepoUrl('');
    setFormBranch('main');
    setFormTargetUrl('');
    setFormScopeNotes('');
    setFormAllowlist('');
    setFormError(null);
    setModalOpen(true);
  };

  const openEditModal = (prj: ProjectDTO) => {
    setEditing(prj);
    setFormName(prj.name);
    setFormDesc(prj.description);
    setFormType(prj.projectType);
    setFormRepoUrl(prj.repositoryUrl || '');
    setFormBranch(prj.repositoryBranch || 'main');
    setFormTargetUrl(prj.targetUrl || '');
    setFormScopeNotes(prj.scopeNotes);
    setFormAllowlist(prj.allowedTargets.join(', '));
    setFormError(null);
    setModalOpen(true);
  };

  const handleSaveProject = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    try {
      const allowedTargets = formAllowlist
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const payload = {
        name: formName.trim(),
        description: formDesc.trim(),
        projectType: formType,
        repositoryUrl: formRepoUrl.trim() || null,
        repositoryBranch: formBranch.trim() || null,
        targetUrl: formTargetUrl.trim() || null,
        scopeNotes: formScopeNotes.trim(),
        allowedTargets,
      };
      if (editing) {
        await api.updateProject(editing.id, payload);
        if (selectedProjectId === editing.id) await loadDetail(editing.id);
      } else {
        const res = await api.createProject(payload);
        onSelectProject(res.project.id);
      }
      setModalOpen(false);
      await loadProjects();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to save project.');
    } finally {
      setSaving(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteProject(deleteTarget.id);
      if (selectedProjectId === deleteTarget.id) onSelectProject(null);
      setDeleteTarget(null);
      await loadProjects();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed.');
    } finally {
      setDeleting(false);
    }
  };

  const handleUploadZip = async (fileToUpload: File) => {
    if (!detail) return;
    if (!fileToUpload.name.toLowerCase().endsWith('.zip')) {
      setUploadStatus({ type: 'error', message: 'Rejected: only .zip archives are accepted.' });
      return;
    }
    setSelectedFile(fileToUpload);
    setUploading(true);
    setUploadProgress(0);
    setUploadStatus(null);
    try {
      const res = await api.uploadProjectZip(detail.project.id, fileToUpload, setUploadProgress);
      setUploadStatus({
        type: 'success',
        message: `Verified & extracted "${res.file.originalFilename}" (${res.file.extractedFilesCount} files, ${formatBytes(
          res.file.extractedSizeBytes
        )}).`,
      });
      await loadDetail(detail.project.id);
      await loadProjects();
    } catch (err) {
      setUploadStatus({
        type: 'error',
        message: err instanceof Error ? err.message : 'Archive rejected during safety checks.',
      });
    } finally {
      setUploading(false);
    }
  };

  if (selectedProjectId) {
    if (detailLoading && !detail) return <LoadingRows count={5} />;
    if (!detail) return null;

    const { project, files, assessments, findings } = detail;

    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => onSelectProject(null)}
              className="p-2 rounded-md border border-slate-800 text-slate-300 hover:bg-slate-800 transition-colors"
              aria-label="Back to projects"
            >
              <ArrowLeft className="w-4 h-4" />
            </button>
            <div>
              <h2 className="text-lg font-semibold text-white">{project.name}</h2>
              <div className="text-xs text-slate-400 mt-0.5">
                {project.projectType} · Owner: {project.ownerName} · Created {project.createdAt.slice(0, 10)}
                {project.isDemo ? ' · DEMO RECORD' : ''}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => openEditModal(project)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border border-slate-700 text-slate-200 hover:bg-slate-800 whitespace-nowrap"
            >
              <Edit3 className="w-3.5 h-3.5" />
              <span>Edit Project</span>
            </button>
            <button
              type="button"
              onClick={() => onStartScanForProject(project.id)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" />
              <span>New Assessment</span>
            </button>
          </div>
        </div>

        {/* Project Summary & Source Upload */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#0F1623] p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Project Scope & Configuration</h3>
            <p className="text-sm text-slate-300 leading-relaxed">
              {project.description || 'No description provided.'}
            </p>
            <dl className="space-y-2 text-xs border-t border-slate-800 pt-3">
              <div className="flex justify-between gap-4">
                <dt className="text-slate-400">Repository</dt>
                <dd className="text-slate-200 font-mono truncate">{project.repositoryUrl || 'Not linked'}</dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-slate-400">Target URL</dt>
                <dd className="text-slate-200 font-mono truncate">{project.targetUrl || 'Not configured'}</dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-slate-400">Allowed Targets</dt>
                <dd className="text-slate-200 font-mono truncate">
                  {project.allowedTargets.length ? project.allowedTargets.join(', ') : 'None allowlisted'}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-slate-400">Scope Notes</dt>
                <dd className="text-slate-300 text-right">{project.scopeNotes || 'Standard workspace scope'}</dd>
              </div>
            </dl>
          </div>

          <div className="lg:col-span-7 rounded-lg border border-slate-800 bg-[#0F1623] p-5">
            <div className="flex items-center justify-between mb-3">
              <div>
                <h3 className="text-sm font-semibold text-white">Source Code Archive Upload (.zip)</h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Protected against path traversal, symlinks, encrypted entries, and ZIP bombs. Stored outside web root.
                </p>
              </div>
            </div>

            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                const dropped = e.dataTransfer.files?.[0];
                if (dropped) void handleUploadZip(dropped);
              }}
              className={`rounded-md border border-dashed p-6 text-center transition-colors ${
                dragActive ? 'border-cyan-400 bg-cyan-500/10' : 'border-slate-700 bg-[#090D16]'
              }`}
            >
              <UploadCloud className="w-7 h-7 text-cyan-400 mx-auto" />
              <p className="mt-2 text-sm text-slate-200">
                Drag and drop a source code <span className="font-mono">.zip</span> archive here, or browse to upload
              </p>
              {selectedFile && (
                <p className="mt-1 text-xs font-mono text-slate-400">
                  Selected: {selectedFile.name} ({formatBytes(selectedFile.size)})
                </p>
              )}
              <input
                ref={fileInputRef}
                type="file"
                accept=".zip,application/zip"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void handleUploadZip(f);
                  e.target.value = '';
                }}
              />
              <button
                type="button"
                disabled={uploading}
                onClick={() => fileInputRef.current?.click()}
                className="mt-4 px-4 py-2 text-xs font-medium rounded-md border border-slate-700 bg-[#0F1623] text-slate-100 hover:bg-slate-800 disabled:opacity-50"
              >
                {uploading ? `Uploading & Extracting (${uploadProgress}%)...` : files.length > 0 ? 'Replace Source Archive' : 'Select ZIP Archive'}
              </button>

              {uploading && (
                <div className="mt-4 max-w-xs mx-auto">
                  <div className="h-1.5 w-full rounded bg-slate-800 overflow-hidden">
                    <div className="h-full bg-cyan-500 transition-all" style={{ width: `${uploadProgress}%` }} />
                  </div>
                </div>
              )}
            </div>

            {uploadStatus && (
              <div
                role="status"
                className={`mt-3 rounded-md border px-3.5 py-2.5 text-xs ${
                  uploadStatus.type === 'success'
                    ? 'border-teal-500/40 bg-teal-500/10 text-teal-300'
                    : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
                }`}
              >
                {uploadStatus.message}
              </div>
            )}

            {files.length > 0 && (
              <div className="mt-4 border-t border-slate-800 pt-3">
                <div className="text-xs font-medium text-slate-400 mb-2">Archive Upload History</div>
                <div className="space-y-2">
                  {files.map((f) => (
                    <div key={f.id} className="flex items-center justify-between text-xs py-1.5 px-2.5 rounded bg-[#090D16] border border-slate-800/80">
                      <div className="flex items-center gap-2 min-w-0">
                        <FileArchive className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                        <span className="font-mono text-slate-200 truncate">{f.originalFilename}</span>
                        <span className="text-slate-500">· {f.extractedFilesCount} files</span>
                      </div>
                      <span className={f.status === 'active' ? 'text-teal-400 font-medium' : 'text-slate-500'}>
                        {f.status === 'active' ? 'Active Snapshot' : 'Superseded'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Associated Assessments & Findings */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-5">
            <h3 className="text-sm font-semibold text-white mb-3">Assessment History ({assessments.length})</h3>
            {assessments.length === 0 ? (
              <p className="text-sm text-slate-400">No assessments executed for this project yet.</p>
            ) : (
              <div className="divide-y divide-slate-800/80">
                {assessments.map((a) => (
                  <div key={a.id} className="py-2.5 flex items-center justify-between text-xs">
                    <div>
                      <div className="font-medium text-slate-200">{a.name}</div>
                      <div className="text-slate-400 mt-0.5">
                        {a.createdAt.slice(0, 10)} · {a.summary.totalFindings} findings
                      </div>
                    </div>
                    <span className="font-mono text-slate-300">{a.status}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-5">
            <h3 className="text-sm font-semibold text-white mb-3">Project Findings ({findings.length})</h3>
            {findings.length === 0 ? (
              <p className="text-sm text-slate-400">No findings recorded for this project yet.</p>
            ) : (
              <div className="divide-y divide-slate-800/80">
                {findings.slice(0, 8).map((f) => (
                  <div key={f.id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
                    <div className="min-w-0">
                      <div className="font-medium text-slate-200 truncate">{f.title}</div>
                      <div className="text-slate-400 font-mono truncate">{f.affectedComponent}</div>
                    </div>
                    <SeverityText severity={f.severity} />
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {modalOpen && renderProjectModal()}
      </div>
    );
  }

  function renderProjectModal() {
    return (
      <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true">
        <div className="w-full max-w-xl rounded-lg border border-slate-700 bg-[#0F1623] p-6 max-h-[90vh] overflow-y-auto">
          <h3 className="text-base font-semibold text-white">
            {editing ? 'Edit Security Project' : 'Create Security Project'}
          </h3>
          <form onSubmit={handleSaveProject} className="mt-4 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Project Name</label>
                <input
                  type="text"
                  required
                  minLength={2}
                  value={formName}
                  onChange={(e) => setFormName(e.target.value)}
                  placeholder="Billing API Service"
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Project Type</label>
                <select
                  value={formType}
                  onChange={(e) => setFormType(e.target.value as ProjectType)}
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white focus:outline-none focus:border-cyan-500"
                >
                  {PROJECT_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Description</label>
              <textarea
                rows={2}
                value={formDesc}
                onChange={(e) => setFormDesc(e.target.value)}
                placeholder="Application scope, tech stack, and owner notes"
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Repository URL (optional)</label>
                <input
                  type="url"
                  value={formRepoUrl}
                  onChange={(e) => setFormRepoUrl(e.target.value)}
                  placeholder="https://github.com/org/repo"
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Branch</label>
                <input
                  type="text"
                  value={formBranch}
                  onChange={(e) => setFormBranch(e.target.value)}
                  placeholder="main"
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Target URL (for TLS/Web scope)</label>
                <input
                  type="text"
                  value={formTargetUrl}
                  onChange={(e) => setFormTargetUrl(e.target.value)}
                  placeholder="https://app.example.com"
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Approved Target Allowlist</label>
                <input
                  type="text"
                  value={formAllowlist}
                  onChange={(e) => setFormAllowlist(e.target.value)}
                  placeholder="app.example.com, api.example.com"
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Assessment Scope Notes</label>
              <input
                type="text"
                value={formScopeNotes}
                onChange={(e) => setFormScopeNotes(e.target.value)}
                placeholder="Authorized repositories and components in scope"
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white focus:outline-none focus:border-cyan-500"
              />
            </div>

            {formError && (
              <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {formError}
              </div>
            )}

            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="px-4 py-2 text-sm font-medium text-slate-300 border border-slate-700 rounded-md hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-4 py-2 text-sm font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                {saving ? 'Saving...' : editing ? 'Save Changes' : 'Create Project'}
              </button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  const filtered = projects.filter(
    (p) =>
      p.name.toLowerCase().includes(search.toLowerCase()) ||
      p.projectType.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search projects by name or type..."
          className="w-full sm:w-80 px-3.5 py-2 text-sm rounded-md border border-slate-800 bg-[#0F1623] text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
        />
        <button
          type="button"
          onClick={openCreateModal}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 transition-colors whitespace-nowrap"
        >
          <Plus className="w-4 h-4" />
          <span>New Project</span>
        </button>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">{error}</div>
      )}

      {loading ? (
        <LoadingRows count={4} />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No Security Projects Found"
          description="Create a project to upload source archives, configure allowed assessment targets, and track vulnerabilities."
          actionLabel="Create Project"
          onAction={openCreateModal}
        />
      ) : (
        <div className="rounded-lg border border-slate-800 bg-[#0F1623] overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-xs text-slate-400">
                <th className="py-3 px-4 font-medium">Project</th>
                <th className="py-3 px-4 font-medium">Type</th>
                <th className="py-3 px-4 font-medium text-right">Scans</th>
                <th className="py-3 px-4 font-medium text-right">Open Findings</th>
                <th className="py-3 px-4 font-medium">Last Assessment</th>
                <th className="py-3 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-sm">
              {filtered.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 px-4">
                    <button
                      type="button"
                      onClick={() => onSelectProject(p.id)}
                      className="font-medium text-white hover:text-cyan-400 transition-colors text-left"
                    >
                      {p.name}
                    </button>
                    <div className="text-xs text-slate-400 truncate max-w-xs">{p.description || 'No description'}</div>
                  </td>
                  <td className="py-3 px-4 text-xs text-slate-300 whitespace-nowrap">{p.projectType}</td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">{p.scanCount ?? 0}</td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums">
                    <span className="text-slate-200">{p.openFindingCount ?? 0}</span>
                    {(p.criticalCount ?? 0) > 0 && (
                      <span className="ml-2 text-xs text-rose-400">({p.criticalCount} Crit)</span>
                    )}
                  </td>
                  <td className="py-3 px-4 text-xs font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {p.lastAssessmentAt ? p.lastAssessmentAt.slice(0, 10) : 'Never'}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => onSelectProject(p.id)}
                        className="p-1.5 text-slate-400 hover:text-cyan-400 rounded"
                        title="Open Project"
                      >
                        <FolderOpen className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => openEditModal(p)}
                        className="p-1.5 text-slate-400 hover:text-white rounded"
                        title="Edit Project"
                      >
                        <Edit3 className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(p)}
                        className="p-1.5 text-slate-400 hover:text-rose-400 rounded"
                        title="Delete Project"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {modalOpen && renderProjectModal()}

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title="Delete Project"
        message={`Deleting "${deleteTarget?.name}" permanently removes all uploaded archives, assessments, and findings associated with this project.`}
        confirmLabel="Delete Project"
        destructive
        loading={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
