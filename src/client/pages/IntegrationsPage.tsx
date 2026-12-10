import React, { useEffect, useState } from 'react';
import { Cloud, ExternalLink, KeyRound, RefreshCw, Unplug } from 'lucide-react';
import { api } from '../api';
import { ConfirmModal, LoadingRows, ScannerStatusText } from '../components/UiPrimitives';
import type { IntegrationDTO, ProjectDTO } from '../../shared/types';

export function IntegrationsPage() {
  const [integrations, setIntegrations] = useState<IntegrationDTO[]>([]);
  const [projects, setProjects] = useState<ProjectDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // Configure modal
  const [editing, setEditing] = useState<IntegrationDTO | null>(null);
  const [token, setToken] = useState('');
  const [organization, setOrganization] = useState('');
  const [groupId, setGroupId] = useState('');
  const [projectKey, setProjectKey] = useState('');
  const [repoOwner, setRepoOwner] = useState('');
  const [repoName, setRepoName] = useState('');
  const [targetId, setTargetId] = useState('');
  const [applicationToken, setApplicationToken] = useState('');
  const [deploymentSlug, setDeploymentSlug] = useState('');
  const [domainId, setDomainId] = useState('');
  const [containerRepoId, setContainerRepoId] = useState('');
  const [baseUrl, setBaseUrl] = useState('');
  const [connecting, setConnecting] = useState(false);

  // Sync modal
  const [syncTarget, setSyncTarget] = useState<IntegrationDTO | null>(null);
  const [syncProjectId, setSyncProjectId] = useState('');
  const [syncing, setSyncing] = useState(false);

  // Disconnect confirm
  const [disconnectTarget, setDisconnectTarget] = useState<IntegrationDTO | null>(null);

  const loadData = async () => {
    setLoading(true);
    try {
      const [intRes, prjRes] = await Promise.all([api.listIntegrations(), api.listProjects()]);
      setIntegrations(intRes.items);
      setProjects(prjRes.items);
      if (prjRes.items[0] && !syncProjectId) setSyncProjectId(prjRes.items[0].id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load integrations.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const openConfigModal = (item: IntegrationDTO) => {
    setEditing(item);
    setToken('');
    setOrganization(item.config.organization || '');
    setGroupId(item.config.groupId || '');
    setProjectKey(item.config.projectKey || '');
    setRepoOwner(item.config.repoOwner || '');
    setRepoName(item.config.repoName || '');
    setTargetId(item.config.targetId || '');
    setApplicationToken(item.config.applicationToken || '');
    setDeploymentSlug(item.config.deploymentSlug || '');
    setDomainId(item.config.domainId || '');
    setContainerRepoId(item.config.containerRepoId || '');
    setBaseUrl(item.config.baseUrl || '');
    setError(null);
  };

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    setConnecting(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await api.connectIntegration(editing.provider, {
        token: token.trim() || undefined,
        config: {
          organization: organization.trim() || undefined,
          groupId: groupId.trim() || undefined,
          projectKey: projectKey.trim() || undefined,
          repoOwner: repoOwner.trim() || undefined,
          repoName: repoName.trim() || undefined,
          targetId: targetId.trim() || undefined,
          applicationToken: applicationToken.trim() || undefined,
          deploymentSlug: deploymentSlug.trim() || undefined,
          domainId: domainId.trim() || undefined,
          containerRepoId: containerRepoId.trim() || undefined,
          baseUrl: baseUrl.trim() || undefined,
        },
      });
      setIntegrations((prev) => prev.map((i) => (i.provider === editing.provider ? res.integration : i)));
      if (res.integration.status === 'Connected') {
        setSuccessMsg(`${res.integration.displayName} validated and connected.`);
      } else {
        setError(res.integration.errorMessage || `Validation returned: ${res.integration.status}`);
      }
      setEditing(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Connection validation failed.');
    } finally {
      setConnecting(false);
    }
  };

  const handleSync = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!syncTarget || !syncProjectId) return;
    setSyncing(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await api.syncIntegration(syncTarget.provider, syncProjectId);
      setSuccessMsg(
        `Retrieved ${res.importedCount} existing finding(s) from ${syncTarget.displayName} into assessment ${res.assessmentId}.`
      );
      setSyncTarget(null);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Finding synchronization failed.');
    } finally {
      setSyncing(false);
    }
  };

  const handleDisconnect = async () => {
    if (!disconnectTarget) return;
    setError(null);
    setSuccessMsg(null);
    const targetName = disconnectTarget.displayName;
    try {
      await api.disconnectIntegration(disconnectTarget.provider);
      setDisconnectTarget(null);
      setSuccessMsg(`Disconnected ${targetName} and purged encrypted credential.`);
      await loadData();
    } catch (err) {
      setDisconnectTarget(null);
      setError(err instanceof Error ? err.message : `Unable to disconnect ${targetName}.`);
    }
  };

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-5">
        <h2 className="text-base font-semibold text-white">External Security API Provider Integrations</h2>
        <p className="mt-1 text-xs text-slate-400 leading-relaxed max-w-4xl">
          Connect official cloud security APIs using server-side AES-256-GCM encrypted credentials. Credentials are validated live against each provider API and never exposed to the browser. Providers marked <span className="text-slate-200 font-medium">Active API Scan + Sync</span> can trigger new remote scans in Assessments and retrieve findings; providers marked <span className="text-slate-200 font-medium">Findings Retrieval Only</span> sync existing findings from scans run externally.
        </p>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">{error}</div>
      )}
      {successMsg && (
        <div className="rounded-md border border-teal-500/40 bg-teal-500/10 px-4 py-3 text-xs text-teal-300">{successMsg}</div>
      )}

      {loading ? (
        <LoadingRows count={5} />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-5">
          {integrations.map((intItem) => (
            <div key={intItem.provider} className="rounded-lg border border-slate-800 bg-[#0F1623] p-5 flex flex-col justify-between space-y-4">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Cloud className="w-5 h-5 text-cyan-400 shrink-0" />
                    <div className="min-w-0">
                      <h3 className="text-sm font-semibold text-white truncate">{intItem.displayName}</h3>
                      <div className="text-xs text-slate-400">
                        {intItem.capabilityMode === 'active_scan'
                          ? 'Active API Scan + Sync'
                          : 'Findings Retrieval Only'}
                      </div>
                    </div>
                  </div>
                  <ScannerStatusText status={intItem.statusLabel || intItem.status} />
                </div>

                <div className="text-xs text-slate-400 space-y-1">
                  <div>
                    <span className="text-slate-300 font-medium">Auth:</span> {intItem.authMethod}
                  </div>
                  <div>
                    <span className="text-slate-300 font-medium">Inputs:</span> {intItem.supportedInputs.join(', ')}
                  </div>
                  <div className="text-slate-500">{intItem.pricingQuotaNotes}</div>
                </div>

                <dl className="text-xs space-y-1.5 border-t border-slate-800 pt-3">
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Credentials Stored</dt>
                    <dd className="font-mono text-slate-200">{intItem.hasCredentials ? 'Encrypted (AES-256)' : 'None'}</dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Last Validated</dt>
                    <dd className="font-mono text-slate-300">
                      {intItem.lastValidatedAt ? intItem.lastValidatedAt.slice(0, 19) + 'Z' : 'Never'}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Last Sync</dt>
                    <dd className="font-mono text-slate-300">
                      {intItem.lastSyncAt ? `${intItem.lastSyncAt.slice(0, 10)} (${intItem.lastImportedCount})` : 'Never'}
                    </dd>
                  </div>
                </dl>

                {intItem.errorMessage && (
                  <div className="rounded border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-300">
                    {intItem.errorMessage}
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => openConfigModal(intItem)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-slate-700 text-slate-200 hover:bg-slate-800"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>{intItem.hasCredentials ? 'Configure / Test' : 'Connect'}</span>
                </button>

                {intItem.status === 'Connected' && (
                  <button
                    type="button"
                    disabled={projects.length === 0}
                    onClick={() => setSyncTarget(intItem)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded bg-cyan-600 text-white hover:bg-cyan-500 disabled:opacity-50"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Sync Findings</span>
                  </button>
                )}

                <a
                  href={intItem.documentationUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 px-2 py-1.5 text-xs text-slate-400 hover:text-slate-200"
                >
                  <span>Docs</span>
                  <ExternalLink className="w-3 h-3" />
                </a>

                {intItem.hasCredentials && (
                  <button
                    type="button"
                    onClick={() => setDisconnectTarget(intItem)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded text-rose-300 hover:bg-rose-500/10 ml-auto"
                  >
                    <Unplug className="w-3.5 h-3.5" />
                    <span>Disconnect</span>
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Connect / Validate Modal */}
      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true">
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0F1623] p-6 max-h-[90vh] overflow-y-auto">
            <h3 className="text-base font-semibold text-white">Configure {editing.displayName}</h3>
            <p className="text-xs text-slate-400 mt-1">{editing.authMethod}</p>
            <form onSubmit={handleConnect} className="mt-4 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  {editing.provider === 'aikido' ? 'Client Credentials (client_id:client_secret or JWT)' : 'API Token / Key'}{' '}
                  {editing.hasCredentials ? '(leave blank to re-test saved credential)' : ''}
                </label>
                <input
                  type="password"
                  required={!editing.hasCredentials}
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder={editing.provider === 'aikido' ? 'client_id:client_secret' : 'Enter API token'}
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                />
              </div>

              {(editing.provider === 'aquilax' ||
                editing.provider === 'snyk' ||
                editing.provider === 'sonarcloud' ||
                editing.provider === 'stackhawk') && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Organization {editing.provider === 'snyk' ? 'UUID / Slug' : 'ID / Key (auto-discovered if supported)'}
                  </label>
                  <input
                    type="text"
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    placeholder="Organization ID or slug"
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  />
                </div>
              )}

              {editing.provider === 'aquilax' && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">AquilaX Group ID (optional if auto-discovered)</label>
                  <input
                    type="text"
                    value={groupId}
                    onChange={(e) => setGroupId(e.target.value)}
                    placeholder="group-id"
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  />
                </div>
              )}

              {editing.provider === 'semgrep' && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Deployment Slug (auto-discovered if omitted)</label>
                  <input
                    type="text"
                    value={deploymentSlug}
                    onChange={(e) => setDeploymentSlug(e.target.value)}
                    placeholder="my-org"
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  />
                </div>
              )}

              {editing.provider === 'sonarcloud' && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">SonarCloud Project Key</label>
                  <input
                    type="text"
                    required
                    value={projectKey}
                    onChange={(e) => setProjectKey(e.target.value)}
                    placeholder="my-org_my-project"
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  />
                </div>
              )}

              {editing.provider === 'probely' && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Probely Target ID</label>
                  <input
                    type="text"
                    value={targetId}
                    onChange={(e) => setTargetId(e.target.value)}
                    placeholder="target-id"
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  />
                </div>
              )}

              {editing.provider === 'beaglesecurity' && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Beagle Application Token</label>
                  <input
                    type="text"
                    required
                    value={applicationToken}
                    onChange={(e) => setApplicationToken(e.target.value)}
                    placeholder="application_token"
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  />
                </div>
              )}

              {editing.provider === 'aikido' && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Domain ID (optional)</label>
                    <input
                      type="text"
                      value={domainId}
                      onChange={(e) => setDomainId(e.target.value)}
                      placeholder="12345"
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Container Repo ID</label>
                    <input
                      type="text"
                      value={containerRepoId}
                      onChange={(e) => setContainerRepoId(e.target.value)}
                      placeholder="67890"
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                    />
                  </div>
                </div>
              )}

              {editing.provider === 'github' && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Repo Owner</label>
                    <input
                      type="text"
                      required
                      value={repoOwner}
                      onChange={(e) => setRepoOwner(e.target.value)}
                      placeholder="octocat"
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Repo Name</label>
                    <input
                      type="text"
                      required
                      value={repoName}
                      onChange={(e) => setRepoName(e.target.value)}
                      placeholder="hello-world"
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                    />
                  </div>
                </div>
              )}

              {(editing.provider === 'aquilax' || editing.provider === 'aikido') && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Custom Regional Base URL (HTTPS, optional)</label>
                  <input
                    type="url"
                    value={baseUrl}
                    onChange={(e) => setBaseUrl(e.target.value)}
                    placeholder={editing.provider === 'aikido' ? 'https://app.aikido.dev' : 'https://aquilax.ai'}
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                  />
                </div>
              )}

              <div className="flex justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setEditing(null)}
                  className="px-4 py-2 text-xs font-medium text-slate-300 border border-slate-700 rounded-md hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={connecting}
                  className="px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 disabled:opacity-50"
                >
                  {connecting ? 'Validating...' : 'Validate & Connect'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Sync Modal */}
      {syncTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true">
          <div className="w-full max-w-md rounded-lg border border-slate-700 bg-[#0F1623] p-6">
            <h3 className="text-base font-semibold text-white">Sync Findings from {syncTarget.displayName}</h3>
            <p className="text-xs text-slate-400 mt-1">
              Retrieves existing findings from {syncTarget.displayName} and normalizes them into the selected STP project.
            </p>
            <form onSubmit={handleSync} className="mt-4 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Destination Project</label>
                <select
                  required
                  value={syncProjectId}
                  onChange={(e) => setSyncProjectId(e.target.value)}
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white"
                >
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setSyncTarget(null)}
                  className="px-4 py-2 text-xs font-medium text-slate-300 border border-slate-700 rounded-md hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={syncing}
                  className="px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 disabled:opacity-50"
                >
                  {syncing ? 'Importing...' : 'Import Findings'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <ConfirmModal
        open={Boolean(disconnectTarget)}
        title="Disconnect Integration"
        message={`Disconnecting ${disconnectTarget?.displayName} removes the stored encrypted API credential from this workspace.`}
        confirmLabel="Disconnect"
        destructive
        onConfirm={handleDisconnect}
        onCancel={() => setDisconnectTarget(null)}
      />
    </div>
  );
}
