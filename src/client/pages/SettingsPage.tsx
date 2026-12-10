import React, { useEffect, useState } from 'react';
import { api } from '../api';
import { ConfirmModal } from '../components/UiPrimitives';
import type { RuntimeStatusDTO, UserDTO, WorkspaceDTO } from '../../shared/types';

export function SettingsPage({
  user,
  workspace,
  onUserUpdated,
  onWorkspaceUpdated,
}: {
  user: UserDTO;
  workspace: WorkspaceDTO;
  onUserUpdated: (user: UserDTO) => void;
  onWorkspaceUpdated: (workspace: WorkspaceDTO) => void;
}) {
  const [userName, setUserName] = useState(user.name);
  const [wsName, setWsName] = useState(workspace.name);
  const [retentionDays, setRetentionDays] = useState(workspace.retentionDays);
  const [runtimeStatus, setRuntimeStatus] = useState<RuntimeStatusDTO | null>(null);
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingWs, setSavingWs] = useState(false);
  const [demoLoading, setDemoLoading] = useState(false);
  const [clearOpen, setClearOpen] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  useEffect(() => {
    api
      .health()
      .then((res) => setRuntimeStatus(res.runtimeStatus))
      .catch(() => {});
  }, []);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingProfile(true);
    setFeedback(null);
    try {
      const res = await api.updateProfile(userName.trim());
      onUserUpdated(res.user);
      setFeedback({ type: 'success', text: 'Profile updated.' });
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : 'Unable to update profile.' });
    } finally {
      setSavingProfile(false);
    }
  };

  const handleSaveWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingWs(true);
    setFeedback(null);
    try {
      const res = await api.updateWorkspace({ name: wsName.trim(), retentionDays });
      onWorkspaceUpdated(res.workspace);
      setFeedback({ type: 'success', text: 'Workspace settings saved.' });
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : 'Unable to update workspace.' });
    } finally {
      setSavingWs(false);
    }
  };

  const handleLoadDemo = async () => {
    setDemoLoading(true);
    setFeedback(null);
    try {
      const res = await api.loadDemoData();
      setFeedback({
        type: 'success',
        text: `Loaded labeled Demo Dataset (${res.findingsCount} sample findings). Demo records are clearly tagged and never mixed into real scan claims.`,
      });
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : 'Failed to load demo data.' });
    } finally {
      setDemoLoading(false);
    }
  };

  const handleClearDemo = async () => {
    setDemoLoading(true);
    try {
      const res = await api.clearDemoData();
      setClearOpen(false);
      setFeedback({
        type: 'success',
        text: `Cleared ${res.deletedProjects} demo project(s) and associated sample records.`,
      });
    } catch (err) {
      setFeedback({ type: 'error', text: err instanceof Error ? err.message : 'Failed to clear demo data.' });
    } finally {
      setDemoLoading(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-6">
      {feedback && (
        <div
          className={`rounded-md border px-4 py-3 text-xs ${
            feedback.type === 'success'
              ? 'border-teal-500/40 bg-teal-500/10 text-teal-300'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {/* Runtime Architecture & Persistence */}
      {runtimeStatus && (
        <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-6 space-y-3">
          <div>
            <h3 className="text-sm font-semibold text-white">Runtime Architecture & Persistence</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Verified orchestration and storage backends configured in server environment variables.
            </p>
          </div>
          <dl className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div className="rounded border border-slate-800 bg-[#090D16] p-3">
              <dt className="text-slate-400">Execution Architecture</dt>
              <dd className="mt-1 font-mono text-teal-400">API-Only Orchestration</dd>
            </div>
            <div className="rounded border border-slate-800 bg-[#090D16] p-3">
              <dt className="text-slate-400">Database Backend</dt>
              <dd className={`mt-1 font-mono ${runtimeStatus.supabaseDbConfigured ? 'text-teal-400' : 'text-amber-300'}`}>
                {runtimeStatus.supabaseDbConfigured ? 'Supabase PostgreSQL' : 'Local SQLite (Unconfigured)'}
              </dd>
            </div>
            <div className="rounded border border-slate-800 bg-[#090D16] p-3">
              <dt className="text-slate-400">Archive Storage</dt>
              <dd className={`mt-1 font-mono ${runtimeStatus.supabaseStorageConfigured ? 'text-teal-400' : 'text-amber-300'}`}>
                {runtimeStatus.supabaseStorageConfigured ? 'Supabase Storage' : 'Local Temp (Unconfigured)'}
              </dd>
            </div>
          </dl>
        </div>
      )}

      {/* User Profile */}
      <form onSubmit={handleSaveProfile} className="rounded-lg border border-slate-800 bg-[#0F1623] p-6 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-white">User Profile</h3>
          <p className="text-xs text-slate-400 mt-0.5">Account identity for audit logs and assessment authorizations.</p>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Display Name</label>
            <input
              type="text"
              required
              minLength={2}
              value={userName}
              onChange={(e) => setUserName(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Email</label>
            <input
              type="text"
              disabled
              value={user.email}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-800 bg-[#090D16] text-slate-400"
            />
          </div>
        </div>
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={savingProfile}
            className="px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500"
          >
            {savingProfile ? 'Saving...' : 'Save Profile'}
          </button>
        </div>
      </form>

      {/* Workspace Settings */}
      <form onSubmit={handleSaveWorkspace} className="rounded-lg border border-slate-800 bg-[#0F1623] p-6 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-white">Workspace & Retention Policy</h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Workspace isolation ensures projects, uploaded archives, and encrypted credentials remain private to this workspace.
          </p>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Workspace Name</label>
            <input
              type="text"
              required
              minLength={2}
              value={wsName}
              onChange={(e) => setWsName(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Artifact Retention (Days)</label>
            <input
              type="number"
              min={7}
              max={3650}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number.parseInt(e.target.value || '90', 10))}
              className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-700 bg-[#090D16] text-white"
            />
          </div>
        </div>
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={savingWs}
            className="px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500"
          >
            {savingWs ? 'Saving...' : 'Update Workspace'}
          </button>
        </div>
      </form>

      {/* Demo Data Management */}
      <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-6 space-y-3">
        <h3 className="text-sm font-semibold text-white">Demo Mode Dataset</h3>
        <p className="text-xs text-slate-400 leading-relaxed">
          Optional sample records for evaluating triage, comparison, and report generation. All demo items are explicitly marked <span className="font-mono text-amber-400">[DEMO]</span> and can be purged cleanly at any time.
        </p>
        <div className="flex flex-wrap gap-3 pt-1">
          <button
            type="button"
            disabled={demoLoading}
            onClick={handleLoadDemo}
            className="px-4 py-2 text-xs font-medium rounded-md border border-slate-700 text-slate-200 hover:bg-slate-800"
          >
            Load Labeled Demo Data
          </button>
          <button
            type="button"
            disabled={demoLoading}
            onClick={() => setClearOpen(true)}
            className="px-4 py-2 text-xs font-medium rounded-md border border-rose-500/40 text-rose-300 hover:bg-rose-500/10"
          >
            Clear Demo Data
          </button>
        </div>
      </div>

      <ConfirmModal
        open={clearOpen}
        title="Clear Demo Data"
        message="This will remove all demo-labeled projects, assessments, findings, and reports from your workspace while preserving your real assessments."
        confirmLabel="Clear Demo Data"
        destructive
        loading={demoLoading}
        onConfirm={handleClearDemo}
        onCancel={() => setClearOpen(false)}
      />
    </div>
  );
}
