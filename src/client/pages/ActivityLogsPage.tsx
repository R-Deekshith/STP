import React, { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { api } from '../api';
import { EmptyState, LoadingRows } from '../components/UiPrimitives';
import type { ActivityLogDTO } from '../../shared/types';

export function ActivityLogsPage() {
  const [logs, setLogs] = useState<ActivityLogDTO[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [resultFilter, setResultFilter] = useState('');
  const [page, setPage] = useState(0);
  const pageSize = 30;

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await api.listActivity({
          search,
          result: resultFilter,
          limit: pageSize,
          offset: page * pageSize,
        });
        setLogs(res.items);
        setTotal(res.total);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load activity logs.');
      } finally {
        setLoading(false);
      }
    };
    void load();
  }, [search, resultFilter, page]);

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row gap-3">
        <input
          type="search"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setPage(0);
          }}
          placeholder="Search action, user, resource..."
          className="w-full sm:w-80 px-3.5 py-2 text-xs rounded-md border border-slate-800 bg-[#0F1623] text-white placeholder:text-slate-500"
        />
        <select
          value={resultFilter}
          onChange={(e) => {
            setResultFilter(e.target.value);
            setPage(0);
          }}
          className="px-3.5 py-2 text-xs rounded-md border border-slate-800 bg-[#0F1623] text-white"
        >
          <option value="">All Outcomes</option>
          <option value="success">Success</option>
          <option value="failure">Failure</option>
          <option value="denied">Denied</option>
        </select>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {loading ? (
        <LoadingRows count={6} />
      ) : logs.length === 0 ? (
        <EmptyState
          title="No Activity Logs Found"
          description="Security actions such as logins, uploads, scans, finding updates, and report exports are recorded here."
        />
      ) : (
        <div className="rounded-lg border border-slate-800 bg-[#0F1623] overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-xs text-slate-400">
                <th className="py-3 px-4 font-medium">Timestamp</th>
                <th className="py-3 px-4 font-medium">User</th>
                <th className="py-3 px-4 font-medium">Action</th>
                <th className="py-3 px-4 font-medium">Resource</th>
                <th className="py-3 px-4 font-medium">Outcome</th>
                <th className="py-3 px-4 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {logs.map((log) => (
                <tr key={log.id} className="hover:bg-slate-800/20">
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {log.createdAt.slice(0, 19)}Z
                  </td>
                  <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">{log.userName}</td>
                  <td className="py-2.5 px-4 font-mono text-cyan-300 whitespace-nowrap">{log.action}</td>
                  <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">
                    {log.resourceType} {log.resourceId ? `(${log.resourceId.slice(0, 14)})` : ''}
                  </td>
                  <td className="py-2.5 px-4 whitespace-nowrap">
                    <span
                      className={
                        log.result === 'success'
                          ? 'text-teal-400'
                          : log.result === 'denied'
                          ? 'text-amber-400'
                          : 'text-rose-400'
                      }
                    >
                      {log.result}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-400 max-w-xs truncate">
                    {Object.keys(log.metadata).length ? JSON.stringify(log.metadata) : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="px-4 py-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span className="font-mono tabular-nums">
              {total} total entries
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="p-1.5 rounded border border-slate-700 disabled:opacity-40"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <span className="font-mono tabular-nums">
                {page + 1} / {totalPages}
              </span>
              <button
                type="button"
                disabled={page + 1 >= totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="p-1.5 rounded border border-slate-700 disabled:opacity-40"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
