import React, { useState } from 'react';
import { Shield, Lock, ArrowRight, UserCheck } from 'lucide-react';
import { api } from '../api';
import type { UserDTO, WorkspaceDTO } from '../../shared/types';

export function AuthScreen({
  onAuthenticated,
}: {
  onAuthenticated: (token: string, user: UserDTO, workspace: WorkspaceDTO) => void;
}) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [workspaceName, setWorkspaceName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (mode === 'login') {
        const res = await api.login({ email, password });
        onAuthenticated(res.token, res.user, res.workspace);
      } else {
        const res = await api.register({
          email,
          name,
          password,
          workspaceName: workspaceName.trim() || undefined,
        });
        onAuthenticated(res.token, res.user, res.workspace);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleGuest = async () => {
    setError(null);
    setLoading(true);
    try {
      const res = await api.enterGuest();
      onAuthenticated(res.token, res.user, res.workspace);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to start guest workspace.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100 flex items-center justify-center p-6">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 border border-slate-800 rounded-lg bg-[#0F1623] overflow-hidden">
        <div className="lg:col-span-5 p-8 border-b lg:border-b-0 lg:border-r border-slate-800 flex flex-col justify-between bg-[#0B111E]">
          <div>
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-md bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                <Shield className="w-4 h-4" />
              </div>
              <span className="text-base font-bold tracking-tight text-white">STP</span>
            </div>
            <h1 className="mt-6 text-2xl font-semibold tracking-tight text-white text-balance">
              Security Testing Platform
            </h1>
            <p className="mt-3 text-sm text-slate-400 leading-relaxed">
              Centralized application security assessment, source archive analysis, vulnerability triage, and audit-ready reporting in isolated workspaces.
            </p>
          </div>

          <div className="mt-8 space-y-3 text-xs text-slate-400">
            <div className="flex items-start gap-2.5">
              <Lock className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
              <span>Workspace-isolated projects, encrypted third-party API credentials, and hardened ZIP extraction.</span>
            </div>
            <div className="flex items-start gap-2.5">
              <UserCheck className="w-4 h-4 text-teal-400 shrink-0 mt-0.5" />
              <span>Every scanner status reflects real host verification—no simulated connections or synthetic findings.</span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-7 p-8">
          <div className="flex items-center gap-1 p-1 bg-[#090D16] border border-slate-800 rounded-md w-fit">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`px-4 py-1.5 text-sm font-medium rounded transition-colors whitespace-nowrap ${
                mode === 'login' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`px-4 py-1.5 text-sm font-medium rounded transition-colors whitespace-nowrap ${
                mode === 'register' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
                <input
                  type="text"
                  required
                  minLength={2}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full px-3.5 py-2.5 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="security@company.com"
                className="w-full px-3.5 py-2.5 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Password {mode === 'register' && <span className="text-slate-500">(minimum 8 characters)</span>}
              </label>
              <input
                type="password"
                required
                minLength={mode === 'register' ? 8 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="w-full px-3.5 py-2.5 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Workspace Name <span className="text-slate-500">(optional)</span>
                </label>
                <input
                  type="text"
                  value={workspaceName}
                  onChange={(e) => setWorkspaceName(e.target.value)}
                  placeholder="AppSec Engineering"
                  className="w-full px-3.5 py-2.5 text-sm rounded-md border border-slate-700 bg-[#090D16] text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
            )}

            {error && (
              <div role="alert" className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full px-4 py-2.5 text-sm font-semibold rounded-md bg-cyan-600 text-white hover:bg-cyan-500 transition-colors disabled:opacity-50"
            >
              {loading ? 'Authenticating...' : mode === 'login' ? 'Sign In to Workspace' : 'Create Account & Workspace'}
            </button>
          </form>

          <div className="mt-6 pt-6 border-t border-slate-800">
            <button
              type="button"
              onClick={handleGuest}
              disabled={loading}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium rounded-md border border-slate-700 text-slate-200 hover:bg-slate-800/70 transition-colors"
            >
              <span>Enter Guest Workspace</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <p className="mt-2 text-xs text-slate-500 text-center">
              Creates a private, isolated 24-hour workspace backed by the STP relational database.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
