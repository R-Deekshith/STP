-- Server-side upload intents bind a one-time Storage object path to an authenticated workspace member.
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

ALTER TABLE project_upload_sessions ENABLE ROW LEVEL SECURITY;
