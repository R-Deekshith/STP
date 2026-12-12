import fs from 'node:fs';
import path from 'node:path';
import { getDb, isSupabaseDbConfigured, withTransaction } from './database.ts';

const SQLITE_SCHEMA_SQL = `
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
    archive_size_bytes INTEGER NOT NULL,
    extracted_files_count INTEGER NOT NULL,
    extracted_size_bytes INTEGER NOT NULL,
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
    epss_score REAL,
    epss_percentile REAL,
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
`;

async function ensureColumn(table: string, column: string, definition: string): Promise<void> {
  const db = getDb();
  if (db.dialect === 'postgres') {
    await db.exec(`ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS ${column} ${definition}`);
    return;
  }
  const cols = await db.all<{ name: string }>(`PRAGMA table_info(${table})`);
  if (!cols.some((c) => c.name === column)) {
    await db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

export async function runMigrations(): Promise<void> {
  const db = getDb();
  await db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = await db.all<{ version: number }>('SELECT version FROM schema_migrations');
  const applied = new Set(appliedRows.map((r) => Number(r.version)));

  if (!applied.has(1)) {
    const pgSqlPath = path.resolve(process.cwd(), 'supabase', 'migrations', '001_stp_schema.sql');
    const sql = isSupabaseDbConfigured()
      ? fs.readFileSync(pgSqlPath, 'utf8')
      : SQLITE_SCHEMA_SQL;

    await withTransaction(async (tx) => {
      await tx.exec(sql);
      await tx.run(
        'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)',
        1,
        '001_stp_api_only_schema',
        new Date().toISOString()
      );
    });
  }

  // Ensure new architecture columns exist even if migrating from a prior Turn 1 SQLite database
  await ensureColumn('project_files', 'storage_backend', "TEXT NOT NULL DEFAULT 'local_temp'");
  await ensureColumn('project_files', 'storage_object_path', 'TEXT');
  await ensureColumn('scanner_registry', 'capability_mode', "TEXT NOT NULL DEFAULT 'vuln_intelligence'");
  await ensureColumn('scanner_registry', 'auth_method', "TEXT NOT NULL DEFAULT 'None (Public API)'");
  await ensureColumn('scanner_registry', 'supported_inputs_json', "TEXT NOT NULL DEFAULT '[]'");
  await ensureColumn('scanner_registry', 'pricing_quota_notes', "TEXT NOT NULL DEFAULT ''");
  await ensureColumn('assessments', 'execution_mode', "TEXT NOT NULL DEFAULT 'active_scan'");
  await ensureColumn('assessments', 'deleted_at', 'TEXT');
  await ensureColumn('assessment_scanners', 'remote_scan_id', 'TEXT');
  await ensureColumn('findings', 'epss_score', db.dialect === 'postgres' ? 'DOUBLE PRECISION' : 'REAL');
  await ensureColumn('findings', 'epss_percentile', db.dialect === 'postgres' ? 'DOUBLE PRECISION' : 'REAL');
  await ensureColumn('findings', 'is_kev', 'INTEGER NOT NULL DEFAULT 0');
  await ensureColumn('findings', 'kev_due_date', 'TEXT');
  await ensureColumn('findings', 'kev_ransomware_use', 'TEXT');

  // Remove obsolete local/CLI scanner rows from scanner_registry if upgrading
  await db.run(
    `DELETE FROM scanner_registry WHERE id IN ('stp-sast', 'stp-secrets', 'stp-iac', 'stp-tls', 'semgrep-cli', 'trivy-cli', 'gitleaks-cli', 'bandit-cli', 'nuclei')`
  );

  // If upgrading an old SQLite integrations table that had a 3-provider CHECK constraint, rebuild it cleanly
  if (db.dialect === 'sqlite') {
    const tbl = await db.get<{ sql: string }>(
      `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'integrations'`
    );
    if (tbl?.sql && tbl.sql.includes("CHECK(provider IN ('snyk', 'sonarcloud', 'github'))")) {
      await withTransaction(async (tx) => {
        await tx.exec(`
          CREATE TABLE integrations_new (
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
          INSERT INTO integrations_new SELECT * FROM integrations;
          DROP TABLE integrations;
          ALTER TABLE integrations_new RENAME TO integrations;
        `);
      });
    }
  }

  if (!applied.has(2)) {
    if (db.dialect === 'postgres') {
      const rlsTables = [
        'schema_migrations',
        'users',
        'workspaces',
        'workspace_members',
        'sessions',
        'projects',
        'project_files',
        'scanner_registry',
        'scanner_configurations',
        'scanner_connections',
        'assessments',
        'assessment_scanners',
        'assessment_jobs',
        'findings',
        'assessment_findings',
        'finding_events',
        'remediation_notes',
        'integrations',
        'reports',
        'activity_logs',
      ];
      await withTransaction(async (tx) => {
        for (const tbl of rlsTables) {
          await tx.exec(`ALTER TABLE ${tbl} ENABLE ROW LEVEL SECURITY;`);
        }
        await tx.run(
          'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)',
          2,
          '002_enable_postgres_rls',
          new Date().toISOString()
        );
      });
    } else {
      await db.run(
        'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)',
        2,
        '002_enable_postgres_rls',
        new Date().toISOString()
      );
    }
  }
  if (!applied.has(3)) {
    await withTransaction(async (tx) => {
      await tx.exec(`
        CREATE TABLE IF NOT EXISTS rate_limit_buckets (
          bucket_key TEXT PRIMARY KEY,
          request_count INTEGER NOT NULL,
          reset_at BIGINT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_rate_limit_reset_at ON rate_limit_buckets(reset_at);
      `);
      if (db.dialect === 'postgres') {
        await tx.exec('ALTER TABLE rate_limit_buckets ENABLE ROW LEVEL SECURITY;');
      }
      await tx.run(
        'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT(version) DO NOTHING',
        3,
        '003_shared_database_rate_limits',
        new Date().toISOString()
      );
    });
  }
  if (!applied.has(4)) {
    await withTransaction(async (tx) => {
      await tx.exec(`
        CREATE TABLE IF NOT EXISTS project_upload_sessions (
          id TEXT PRIMARY KEY,
          workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
          project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
          object_path TEXT NOT NULL UNIQUE,
          original_filename TEXT NOT NULL,
          uploaded_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_project_upload_sessions_expiry
          ON project_upload_sessions(expires_at);
      `);
      if (db.dialect === 'postgres') {
        await tx.exec('ALTER TABLE project_upload_sessions ENABLE ROW LEVEL SECURITY;');
      }
      await tx.run(
        'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?) ON CONFLICT(version) DO NOTHING',
        4,
        '004_secure_direct_project_uploads',
        new Date().toISOString()
      );
    });
  }
}

