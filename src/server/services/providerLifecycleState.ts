import type { AssessmentStatus, ProviderLifecycleStatus } from '../../shared/types.ts';

type ActivePhase = 'Scan Submitted' | 'Running';

// Maps `${assessmentId}:${providerId}` -> phase
const assessmentPhaseMap = new Map<string, ActivePhase>();
// Maps `${workspaceId}:${providerId}` -> { assessmentId, phase }
const workspaceActiveMap = new Map<string, { assessmentId: string; phase: ActivePhase }>();

export function setProviderExecutionPhase(
  workspaceId: string,
  assessmentId: string,
  providerId: string,
  phase: ActivePhase | null
): void {
  const aKey = `${assessmentId}:${providerId}`;
  const wKey = `${workspaceId}:${providerId}`;
  if (phase === null) {
    assessmentPhaseMap.delete(aKey);
    const cur = workspaceActiveMap.get(wKey);
    if (cur?.assessmentId === assessmentId) {
      workspaceActiveMap.delete(wKey);
    }
    return;
  }
  assessmentPhaseMap.set(aKey, phase);
  workspaceActiveMap.set(wKey, { assessmentId, phase });
}

export function clearWorkspaceAssessmentPhases(workspaceId: string, assessmentId: string): void {
  for (const key of assessmentPhaseMap.keys()) {
    if (key.startsWith(`${assessmentId}:`)) {
      assessmentPhaseMap.delete(key);
    }
  }
  for (const [wKey, val] of workspaceActiveMap.entries()) {
    if (wKey.startsWith(`${workspaceId}:`) && val.assessmentId === assessmentId) {
      workspaceActiveMap.delete(wKey);
    }
  }
}

export function getAssessmentScannerPhase(assessmentId: string, providerId: string): ActivePhase | null {
  return assessmentPhaseMap.get(`${assessmentId}:${providerId}`) ?? null;
}

export function getWorkspaceProviderExecutionPhase(workspaceId: string, providerId: string): ActivePhase | null {
  return workspaceActiveMap.get(`${workspaceId}:${providerId}`)?.phase ?? null;
}

export function resolveConnectionStatusLabel(
  rawStatus: string,
  activePhase?: ActivePhase | null
): ProviderLifecycleStatus {
  if (activePhase) return activePhase;
  if (rawStatus === 'Connected' || rawStatus === 'Available') return 'Connected';
  if (rawStatus === 'Plan restricted') return 'Plan restricted';
  if (rawStatus === 'Not configured' || rawStatus === 'Disconnected') return 'Not Connected';
  return 'Failed';
}

export function resolveAssessmentScannerStatusLabel(
  status: AssessmentStatus,
  activePhase?: ActivePhase | null,
  message?: string | null
): ProviderLifecycleStatus {
  if (message?.startsWith('Skipped:')) return 'Skipped';
  if (status === 'queued') return 'Scan Submitted';
  if (status === 'running') return activePhase ?? 'Running';
  if (status === 'completed') return 'Completed';
  if (status === 'partially_completed') return 'Completed with Errors';
  return 'Failed';
}
