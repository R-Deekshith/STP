-- STP (Security Testing Platform) PostgreSQL Schema for Supabase

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  password_hash TEXT,
  is_guest INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  is_guest INTEGER NOT NULL DEFAULT 0,
  retention_days INTEGER NOT NULL DEFAULT 90,
  created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_members (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'analyst', 'viewer')),
  created_at TEXT NOT NULL,
  UNIQUE(workspace_id, user_id)
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  project_type TEXT NOT NULL,
  repository_url TEXT,
  repository_branch TEXT,
  target_url TEXT,
  scope_notes TEXT NOT NULL DEFAULT '',
  allowed_targets_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'archived')),
  is_demo INTEGER NOT NULL DEFAULT 0,
  last_assessment_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_files (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  original_filename TEXT NOT NULL,
  archive_path TEXT NOT NULL,
  extract_dir TEXT NOT NULL,
  storage_backend TEXT NOT NULL DEFAULT 'local_temp',
  storage_object_path TEXT,
  archive_size_bytes BIGINT NOT NULL,
  extracted_files_count INTEGER NOT NULL,
  extracted_size_bytes BIGINT NOT NULL,
  sha256 TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'superseded', 'rejected')),
  uploaded_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scanner_registry (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  secondary_categories_json TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL,
  integration_method TEXT NOT NULL,
  capability_mode TEXT NOT NULL DEFAULT 'vuln_intelligence',
  auth_method TEXT NOT NULL DEFAULT 'None (Public API)',
  supported_inputs_json TEXT NOT NULL DEFAULT '[]',
  pricing_quota_notes TEXT NOT NULL DEFAULT '',
  binary_name TEXT,
  supported_project_types_json TEXT NOT NULL,
  supported_output_formats_json TEXT NOT NULL,
  documentation_url TEXT NOT NULL,
  install_hint TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scanner_configurations (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  scanner_id TEXT NOT NULL REFERENCES scanner_registry(id) ON DELETE CASCADE,
  config_json TEXT NOT NULL DEFAULT '{}',
  updated_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  updated_at TEXT NOT NULL,
  UNIQUE(workspace_id, scanner_id)
);

CREATE TABLE IF NOT EXISTS scanner_connections (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  scanner_id TEXT NOT NULL REFERENCES scanner_registry(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  installed INTEGER NOT NULL DEFAULT 0,
  connected INTEGER NOT NULL DEFAULT 0,
  version TEXT,
  last_checked_at TEXT,
  last_success_at TEXT,
  error_details TEXT,
  UNIQUE(workspace_id, scanner_id)
);

CREATE TABLE IF NOT EXISTS assessments (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  assessment_type TEXT NOT NULL,
  execution_mode TEXT NOT NULL DEFAULT 'active_scan',
  categories_json TEXT NOT NULL DEFAULT '[]',
  target_summary TEXT NOT NULL,
  authorization_confirmed INTEGER NOT NULL DEFAULT 0,
  authorized_by TEXT NOT NULL,
  configuration_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'partially_completed', 'failed', 'cancelled')),
  progress_percent INTEGER NOT NULL DEFAULT 0,
  is_demo INTEGER NOT NULL DEFAULT 0,
  started_at TEXT,
  completed_at TEXT,
  error_message TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessment_scanners (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  scanner_id TEXT NOT NULL REFERENCES scanner_registry(id) ON DELETE CASCADE,
  scanner_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'partially_completed', 'failed', 'cancelled')),
  remote_scan_id TEXT,
  started_at TEXT,
  completed_at TEXT,
  findings_count INTEGER NOT NULL DEFAULT 0,
  error_message TEXT,
  UNIQUE(assessment_id, scanner_id)
);

CREATE TABLE IF NOT EXISTS assessment_jobs (
  id TEXT PRIMARY KEY,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'partially_completed', 'failed', 'cancelled')),
  worker_pid INTEGER,
  queued_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  error_message TEXT
);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  scanner_id TEXT NOT NULL,
  scanner_name TEXT NOT NULL,
  source_origin TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')),
  confidence TEXT NOT NULL CHECK(confidence IN ('High', 'Medium', 'Low')),
  category TEXT NOT NULL,
  affected_component TEXT NOT NULL,
  line_number INTEGER,
  description TEXT NOT NULL,
  technical_evidence TEXT NOT NULL,
  remediation_guidance TEXT NOT NULL,
  cve_reference TEXT,
  cwe_reference TEXT,
  epss_score DOUBLE PRECISION,
  epss_percentile DOUBLE PRECISION,
  is_kev INTEGER NOT NULL DEFAULT 0,
  kev_due_date TEXT,
  kev_ransomware_use TEXT,
  status TEXT NOT NULL DEFAULT 'Open' CHECK(status IN ('Open', 'In Review', 'Confirmed', 'False Positive', 'Accepted Risk', 'Resolved')),
  assigned_to TEXT REFERENCES users(id) ON DELETE SET NULL,
  is_demo INTEGER NOT NULL DEFAULT 0,
  first_detected_at TEXT NOT NULL,
  last_detected_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(workspace_id, project_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS assessment_findings (
  assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  detected_severity TEXT NOT NULL,
  detected_at TEXT NOT NULL,
  PRIMARY KEY (assessment_id, finding_id)
);

CREATE TABLE IF NOT EXISTS finding_events (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  actor_name TEXT NOT NULL,
  event_type TEXT NOT NULL,
  old_value TEXT,
  new_value TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS remediation_notes (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  author_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  author_name TEXT NOT NULL,
  content TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integrations (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  display_name TEXT NOT NULL,
  status TEXT NOT NULL,
  encrypted_token TEXT,
  config_json TEXT NOT NULL DEFAULT '{}',
  last_validated_at TEXT,
  last_sync_at TEXT,
  last_imported_count INTEGER NOT NULL DEFAULT 0,
  error_message TEXT,
  created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(workspace_id, provider)
);

CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  scope_type TEXT NOT NULL,
  assessment_ids_json TEXT NOT NULL DEFAULT '[]',
  finding_ids_json TEXT NOT NULL DEFAULT '[]',
  report_payload_json TEXT NOT NULL,
  is_demo INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_by_name TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activity_logs (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  user_name TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  result TEXT NOT NULL CHECK(result IN ('success', 'failure', 'denied')),
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_projects_workspace ON projects(workspace_id);
CREATE INDEX IF NOT EXISTS idx_project_files_project ON project_files(project_id);
CREATE INDEX IF NOT EXISTS idx_assessments_workspace ON assessments(workspace_id);
CREATE INDEX IF NOT EXISTS idx_assessments_project ON assessments(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_workspace ON findings(workspace_id);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_finding_events_finding ON finding_events(finding_id);
CREATE INDEX IF NOT EXISTS idx_activity_workspace_created ON activity_logs(workspace_id, created_at DESC);

-- Enable Row Level Security on all tables so direct anon/authenticated PostgREST access is denied by default
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE scanner_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE scanner_configurations ENABLE ROW LEVEL SECURITY;
ALTER TABLE scanner_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE assessment_scanners ENABLE ROW LEVEL SECURITY;
ALTER TABLE assessment_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE assessment_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE remediation_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE integrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE activity_logs ENABLE ROW LEVEL SECURITY;

