import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, ExternalLink, Play, RefreshCw, Settings2 } from 'lucide-react';
import { api } from '../api';
import { LoadingRows, ScannerStatusText } from '../components/UiPrimitives';
import type { CapabilityMode, ScannerInfoDTO } from '../../shared/types';

function capabilityLabel(mode: CapabilityMode): string {
  if (mode === 'active_scan') return 'Active API Scan';
  if (mode === 'finding_retrieval') return 'Findings Retrieval (Read-only)';
  return 'Vulnerability Intelligence Feed';
}

function actionButtonLabel(mode: CapabilityMode): string {
  if (mode === 'active_scan') return 'Launch API Scan';
  if (mode === 'finding_retrieval') return 'Retrieve Findings';
  return 'Run Lookup';
}

export function ScannerCenterPage({ onRunAssessment }: { onRunAssessment: () => void }) {
  const [scanners, setScanners] = useState<ScannerInfoDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshingAll, setRefreshingAll] = useState(false);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>('aquilax');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [configScanner, setConfigScanner] = useState<ScannerInfoDTO | null>(null);
  const [configText, setConfigText] = useState('{}');
  const [configError, setConfigError] = useState<string | null>(null);
  const [savingConfig, setSavingConfig] = useState(false);
  const [pageError, setPageError] = useState<string | null>(null);

  const loadScanners = async (refresh = false) => {
    setPageError(null);
    if (refresh) setRefreshingAll(true);
    else setLoading(true);
    try {
      const res = await api.listScanners(refresh);
      setScanners(res.items);
    } catch (err) {
      setPageError(err instanceof Error ? err.message : 'Unable to load provider statuses.');
    } finally {
      setLoading(false);
      setRefreshingAll(false);
    }
  };

  useEffect(() => {
    void loadScanners(false);
  }, []);

  const handleRefreshOne = async (id: string) => {
    setPageError(null);
    setRefreshingId(id);
    try {
      const res = await api.refreshScanner(id);
      setScanners((prev) => prev.map((s) => (s.id === id ? res.scanner : s)));
    } catch (err) {
      setPageError(err instanceof Error ? err.message : 'Unable to test provider status.');
    } finally {
      setRefreshingId(null);
    }
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!configScanner) return;
    setConfigError(null);
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(configText);
    } catch {
      setConfigError('Configuration must be valid JSON.');
      return;
    }
    setSavingConfig(true);
    try {
      const res = await api.saveScannerConfig(configScanner.id, parsed);
      setScanners((prev) => prev.map((s) => (s.id === configScanner.id ? res.scanner : s)));
      setConfigScanner(null);
    } catch (err) {
      setConfigError(err instanceof Error ? err.message : 'Unable to save configuration.');
    } finally {
      setSavingConfig(false);
    }
  };

  const categories = ['ALL', ...Array.from(new Set(scanners.map((s) => s.category)))];
  const visible = categoryFilter === 'ALL' ? scanners : scanners.filter((s) => s.category === categoryFilter);

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-slate-800 bg-[#0F1623] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white">API Providers & Vulnerability Intelligence Engines</h2>
          <p className="mt-1 text-xs text-slate-400 leading-relaxed max-w-3xl">
            STP orchestrates external security APIs and public intelligence feeds without local or CLI scanners. Providers are categorized strictly by verified API capability: <span className="text-slate-200 font-medium">Active API Scan</span>, <span className="text-slate-200 font-medium">Findings Retrieval (Read-only)</span>, and <span className="text-slate-200 font-medium">Vulnerability Intelligence Feed</span> (OSV.dev, FIRST EPSS, CISA KEV).
          </p>
        </div>
        <button
          type="button"
          onClick={() => loadScanners(true)}
          disabled={refreshingAll}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-md border border-slate-700 text-slate-100 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${refreshingAll ? 'animate-spin' : ''}`} />
          <span>{refreshingAll ? 'Verifying APIs...' : 'Verify All Providers'}</span>
        </button>
      </div>

      {pageError && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {pageError}
        </div>
      )}

      {/* Category Filter Bar */}
      <div className="flex flex-wrap items-center gap-1.5">
        {categories.map((cat) => (
          <button
            key={cat}
            type="button"
            onClick={() => setCategoryFilter(cat)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              categoryFilter === cat
                ? 'bg-cyan-600 text-white'
                : 'bg-[#0F1623] border border-slate-800 text-slate-300 hover:text-white'
            }`}
          >
            {cat === 'ALL' ? 'All Categories' : cat}
          </button>
        ))}
      </div>

      {loading ? (
        <LoadingRows count={6} />
      ) : (
        <div className="space-y-2.5">
          {visible.map((s) => {
            const expanded = expandedId === s.id;
            const isOperational = s.status === 'Available' || s.status === 'Connected';
            return (
              <div key={s.id} className="rounded-lg border border-slate-800 bg-[#0F1623] overflow-hidden">
                <div className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <button
                    type="button"
                    onClick={() => setExpandedId(expanded ? null : s.id)}
                    className="flex items-start gap-3 text-left min-w-0 flex-1"
                  >
                    {expanded ? (
                      <ChevronDown className="w-4 h-4 text-slate-400 mt-1 shrink-0" />
                    ) : (
                      <ChevronRight className="w-4 h-4 text-slate-400 mt-1 shrink-0" />
                    )}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-white">{s.name}</span>
                        <span className="text-xs text-slate-400">
                          {s.category} · {capabilityLabel(s.capabilityMode)}
                        </span>
                        {s.version && <span className="text-xs font-mono text-cyan-400">{s.version}</span>}
                      </div>
                      <p className="text-xs text-slate-400 mt-1 line-clamp-1">{s.description}</p>
                    </div>
                  </button>

                  <div className="flex items-center gap-3 shrink-0">
                    <ScannerStatusText status={s.statusLabel || s.status} />
                    <button
                      type="button"
                      onClick={() => handleRefreshOne(s.id)}
                      disabled={refreshingId === s.id}
                      className="px-3 py-1.5 text-xs font-medium rounded border border-slate-700 text-slate-200 hover:bg-slate-800 whitespace-nowrap"
                    >
                      {refreshingId === s.id ? 'Checking...' : 'Test Status'}
                    </button>
                    {isOperational && (
                      <button
                        type="button"
                        onClick={onRunAssessment}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded bg-cyan-600 text-white hover:bg-cyan-500 whitespace-nowrap"
                      >
                        <Play className="w-3 h-3" />
                        <span>{actionButtonLabel(s.capabilityMode)}</span>
                      </button>
                    )}
                  </div>
                </div>

                {expanded && (
                  <div className="px-11 pb-5 pt-2 border-t border-slate-800/80 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                    <div className="space-y-2">
                      <div>
                        <span className="text-slate-400">Description: </span>
                        <span className="text-slate-200">{s.description}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Authentication Method: </span>
                        <span className="text-slate-200">{s.authMethod}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Supported Inputs: </span>
                        <span className="text-slate-200">{s.supportedInputs.join(', ')}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Supported Project Types: </span>
                        <span className="text-slate-200">{s.supportedProjectTypes.join(', ')}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Pricing & Quotas: </span>
                        <span className="text-slate-300">{s.pricingQuotaNotes}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">API Setup Hint: </span>
                        <span className="font-mono text-slate-300">{s.installHint}</span>
                      </div>
                    </div>

                    <div className="space-y-2">
                      <div>
                        <span className="text-slate-400">Capability Mode: </span>
                        <span className="font-mono text-cyan-400">{capabilityLabel(s.capabilityMode)}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Output Formats: </span>
                        <span className="font-mono text-slate-200">{s.supportedOutputFormats.join(', ')}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Last Checked: </span>
                        <span className="font-mono tabular-nums text-slate-200">
                          {s.lastCheckedAt ? s.lastCheckedAt.slice(0, 19) + 'Z' : 'Never'}
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-400">Last Successful Run: </span>
                        <span className="font-mono tabular-nums text-slate-200">
                          {s.lastSuccessAt ? s.lastSuccessAt.slice(0, 19) + 'Z' : 'None yet'}
                        </span>
                      </div>
                      {s.errorDetails && (
                        <div className="rounded border border-slate-700 bg-[#090D16] p-2.5 text-slate-300">
                          <span className="text-amber-400 font-medium">API Status Note: </span>
                          {s.errorDetails}
                        </div>
                      )}
                      <div className="flex items-center gap-3 pt-1">
                        <button
                          type="button"
                          disabled={s.status === 'Plan restricted'}
                          onClick={() => {
                            setConfigScanner(s);
                            setConfigText(JSON.stringify(s.configuration || {}, null, 2));
                            setConfigError(null);
                          }}
                          className="inline-flex items-center gap-1.5 text-cyan-400 hover:text-cyan-300 font-medium disabled:opacity-40 disabled:cursor-not-allowed"
                        >
                          <Settings2 className="w-3.5 h-3.5" />
                          <span>Configure Options</span>
                        </button>
                        <a
                          href={s.documentationUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-200"
                        >
                          <span>API Documentation</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {configScanner && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true">
          <div className="w-full max-w-lg rounded-lg border border-slate-700 bg-[#0F1623] p-6">
            <h3 className="text-base font-semibold text-white">Configure {configScanner.name}</h3>
            <p className="text-xs text-slate-400 mt-1">Provide JSON configuration parameters for this provider adapter.</p>
            <form onSubmit={handleSaveConfig} className="mt-4 space-y-4">
              <textarea
                rows={6}
                value={configText}
                onChange={(e) => setConfigText(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono rounded-md border border-slate-700 bg-[#090D16] text-slate-100 focus:outline-none focus:border-cyan-500"
              />
              {configError && (
                <div className="rounded border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-300">
                  {configError}
                </div>
              )}
              <div className="flex justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setConfigScanner(null)}
                  className="px-4 py-2 text-xs font-medium text-slate-300 border border-slate-700 rounded-md hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingConfig}
                  className="px-4 py-2 text-xs font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500"
                >
                  {savingConfig ? 'Saving...' : 'Save Configuration'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
