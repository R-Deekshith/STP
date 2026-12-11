import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import yauzl from 'yauzl';
import { getDb, withTransaction } from '../db/database.ts';
import { generateId } from '../security/crypto.ts';
import { logActivity } from './activityService.ts';
import type { AuthContext } from './authService.ts';
import {
  deleteZipFromSupabaseStorage,
  downloadZipToFileFromSupabaseStorage,
  uploadZipToSupabaseStorage,
} from './supabaseStorageService.ts';
import type { ProjectFileDTO } from '../../shared/types.ts';

function getUploadSafeguards() {
  const maxFiles = Number.parseInt(process.env.STP_MAX_EXTRACT_FILES || '25000', 10);
  const maxCompressionRatio = Number.parseInt(process.env.STP_MAX_ZIP_RATIO || '100', 10);
  return {
    maxFiles: Number.isFinite(maxFiles) && maxFiles > 0 ? maxFiles : 25000,
    maxCompressionRatio: Number.isFinite(maxCompressionRatio) && maxCompressionRatio > 1 ? maxCompressionRatio : 100,
  };
}

export function getWritableStorageSubdir(localSubdir: string, tmpFolderName: string): string {
  const isServerless = Boolean(process.env.VERCEL || process.env.VERCEL_ENV);
  const preferred = isServerless
    ? path.join(os.tmpdir(), tmpFolderName)
    : path.resolve(process.cwd(), 'storage', localSubdir);
  try {
    if (!fs.existsSync(preferred)) {
      fs.mkdirSync(preferred, { recursive: true, mode: 0o750 });
    }
    return preferred;
  } catch {
    const fallback = path.join(os.tmpdir(), tmpFolderName);
    if (!fs.existsSync(fallback)) {
      fs.mkdirSync(fallback, { recursive: true, mode: 0o750 });
    }
    return fallback;
  }
}

export function getStorageRoot(): string {
  if (process.env.STP_STORAGE_ROOT?.trim()) {
    const custom = path.resolve(process.env.STP_STORAGE_ROOT.trim());
    if (!fs.existsSync(custom)) {
      fs.mkdirSync(custom, { recursive: true, mode: 0o750 });
    }
    return custom;
  }
  return getWritableStorageSubdir('uploads', 'stp-uploads');
}

function assertDiskHeadroom(targetDir: string, requiredBytes: number): void {
  try {
    const stat = fs.statfsSync(targetDir);
    const availableBytes = Number(stat.bavail) * Number(stat.bsize);
    const reserveBytes = 100 * 1024 * 1024;
    if (availableBytes < requiredBytes + reserveBytes) {
      throw new Error('Insufficient server disk space to extract this archive safely.');
    }
  } catch (err: unknown) {
    if (err instanceof Error && err.message.includes('Insufficient server disk space')) {
      throw err;
    }
  }
}

export function sanitizeArchiveEntryPath(rawName: string, extractRoot: string): string {
  if (!rawName || rawName.includes('\0')) {
    throw new Error('Archive rejected: contains invalid null-byte filename.');
  }

  const normalizedSlashes = rawName.replace(/\\/g, '/');

  if (normalizedSlashes.startsWith('/') || /^[a-zA-Z]:/.test(normalizedSlashes)) {
    throw new Error(`Archive rejected: absolute path detected ("${rawName}").`);
  }

  const segments = normalizedSlashes.split('/').filter((s) => s.length > 0);
  for (const seg of segments) {
    if (seg === '.' || seg === '..') {
      throw new Error(`Archive rejected: path traversal segment detected ("${rawName}").`);
    }
  }

  if (segments.length === 0) {
    throw new Error('Archive rejected: empty entry path.');
  }

  const resolved = path.resolve(extractRoot, ...segments);
  const boundary = extractRoot.endsWith(path.sep) ? extractRoot : extractRoot + path.sep;
  if (!resolved.startsWith(boundary)) {
    throw new Error(`Archive rejected: entry escapes extraction boundary ("${rawName}").`);
  }

  return resolved;
}

function isSymlinkEntry(entry: yauzl.Entry): boolean {
  const unixMode = (entry.externalFileAttributes >>> 16) & 0o170000;
  return unixMode === 0o120000;
}

function isEncryptedEntry(entry: yauzl.Entry): boolean {
  return (entry.generalPurposeBitFlag & 0x1) !== 0;
}

export async function validateAndExtractZip(
  zipPath: string,
  extractDir: string
): Promise<{ fileCount: number; extractedBytes: number; sha256: string }> {
  const safeguards = getUploadSafeguards();
  const stat = fs.statSync(zipPath);
  if (stat.size === 0) {
    throw new Error('Archive rejected: uploaded file is empty.');
  }
  const sha256 = await new Promise<string>((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(zipPath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });

  if (!fs.existsSync(extractDir)) {
    fs.mkdirSync(extractDir, { recursive: true, mode: 0o750 });
  }

  const seenCanonicalPaths = new Set<string>();
  let totalExtractedBytes = 0;
  let nextDiskCheckBytes = 16 * 1024 * 1024;
  let totalFiles = 0;

  await new Promise<void>((resolve, reject) => {
    yauzl.open(zipPath, { lazyEntries: true, autoClose: true }, (openErr, zipfile) => {
      if (openErr || !zipfile) {
        return reject(new Error('Archive rejected: malformed or unsupported ZIP container.'));
      }

      let finished = false;
      const fail = (err: Error) => {
        if (finished) return;
        finished = true;
        try {
          zipfile.close();
        } catch {
          // ignore
        }
        reject(err);
      };

      zipfile.on('error', () => fail(new Error('Archive rejected: corrupted ZIP structure detected.')));
      zipfile.on('end', () => {
        if (!finished) {
          finished = true;
          resolve();
        }
      });

      zipfile.on('entry', (entry: yauzl.Entry) => {
        if (finished) return;

        if (isEncryptedEntry(entry)) {
          return fail(new Error(`Archive rejected: encrypted entry "${entry.fileName}" is not permitted.`));
        }

        if (isSymlinkEntry(entry)) {
          return fail(new Error(`Archive rejected: symbolic link "${entry.fileName}" is blocked for security.`));
        }

        if (entry.fileName.endsWith('/')) {
          try {
            const dirPath = sanitizeArchiveEntryPath(entry.fileName, extractDir);
            fs.mkdirSync(dirPath, { recursive: true, mode: 0o750 });
            zipfile.readEntry();
          } catch (err) {
            fail(err instanceof Error ? err : new Error('Invalid directory entry.'));
          }
          return;
        }

        totalFiles += 1;
        if (totalFiles > safeguards.maxFiles) {
          return fail(new Error(`Archive rejected: exceeds operational file count limit (${safeguards.maxFiles}).`));
        }

        if (entry.uncompressedSize > 1024 * 1024) {
          const compressed = Math.max(1, entry.compressedSize);
          if (entry.uncompressedSize / compressed > safeguards.maxCompressionRatio) {
            return fail(new Error(`Archive rejected: suspicious compression ratio on "${entry.fileName}" (ZIP bomb safeguard).`));
          }
        }

        let targetPath: string;
        try {
          targetPath = sanitizeArchiveEntryPath(entry.fileName, extractDir);
        } catch (err) {
          return fail(err instanceof Error ? err : new Error('Invalid archive entry path.'));
        }

        const canonicalKey = path.relative(extractDir, targetPath).toLowerCase();
        if (seenCanonicalPaths.has(canonicalKey)) {
          return fail(new Error(`Archive rejected: duplicate canonical path "${entry.fileName}".`));
        }
        seenCanonicalPaths.add(canonicalKey);

        try {
          assertDiskHeadroom(extractDir, totalExtractedBytes + entry.uncompressedSize);
        } catch (err) {
          return fail(err instanceof Error ? err : new Error('Disk space check failed.'));
        }

        const parentDir = path.dirname(targetPath);
        fs.mkdirSync(parentDir, { recursive: true, mode: 0o750 });

        zipfile.openReadStream(entry, (streamErr, readStream) => {
          if (streamErr || !readStream) {
            return fail(new Error(`Archive rejected: unable to decompress "${entry.fileName}".`));
          }

          let entryBytes = 0;
          const writeStream = fs.createWriteStream(targetPath, { flags: 'wx', mode: 0o640 });

          readStream.on('data', (chunk: Buffer) => {
            entryBytes += chunk.length;
            totalExtractedBytes += chunk.length;

            if (totalExtractedBytes >= nextDiskCheckBytes) {
              try {
                assertDiskHeadroom(extractDir, 0);
                nextDiskCheckBytes = totalExtractedBytes + 16 * 1024 * 1024;
              } catch (err) {
                readStream.destroy();
                writeStream.destroy();
                fail(err instanceof Error ? err : new Error('Insufficient disk space while extracting the archive.'));
                return;
              }
            }

            if (entryBytes > 1024 * 1024) {
              const ratio = entryBytes / Math.max(1, entry.compressedSize);
              if (ratio > safeguards.maxCompressionRatio) {
                readStream.destroy();
                writeStream.destroy();
                fail(new Error(`Archive rejected: runtime compression ratio exceeded ZIP bomb limit on "${entry.fileName}".`));
              }
            }
          });

          readStream.on('error', () => {
            writeStream.destroy();
            fail(new Error(`Archive rejected: corrupted data stream in "${entry.fileName}".`));
          });

          writeStream.on('error', (err) => {
            readStream.destroy();
            fail(new Error(`Extraction failed for "${entry.fileName}": ${err.message}`));
          });

          writeStream.on('finish', () => {
            if (!finished) {
              zipfile.readEntry();
            }
          });

          readStream.pipe(writeStream);
        });
      });

      zipfile.readEntry();
    });
  });

  if (totalFiles === 0) {
    throw new Error('Archive rejected: ZIP archive contains no source files.');
  }

  return {
    fileCount: totalFiles,
    extractedBytes: totalExtractedBytes,
    sha256,
  };
}

export async function processProjectZipUpload(params: {
  auth: AuthContext;
  projectId: string;
  tempFilePath: string;
  originalFilename: string;
  archiveSizeBytes: number;
  fileId?: string;
  existingStorageObjectPath?: string;
}): Promise<ProjectFileDTO> {
  const { auth, projectId, tempFilePath, originalFilename, archiveSizeBytes, existingStorageObjectPath } = params;
  const db = getDb();

  const project = await db.get<{ id: string; name: string }>(
    'SELECT id, name FROM projects WHERE id = ? AND workspace_id = ?',
    projectId,
    auth.workspace.id
  );

  if (!project) {
    if (fs.existsSync(tempFilePath)) fs.unlinkSync(tempFilePath);
    throw new Error('Project not found in your workspace.');
  }

  const fileId = params.fileId || generateId('file');
  const projectRoot = path.join(getStorageRoot(), auth.workspace.id, projectId, fileId);
  const permanentZipPath = path.join(projectRoot, 'source.zip');
  const extractDir = path.join(projectRoot, 'extracted');

  try {
    fs.mkdirSync(projectRoot, { recursive: true, mode: 0o750 });
    fs.renameSync(tempFilePath, permanentZipPath);

    const { fileCount, extractedBytes, sha256 } = await validateAndExtractZip(permanentZipPath, extractDir);

    const storageResult = existingStorageObjectPath
      ? { backend: 'supabase' as const, objectPath: existingStorageObjectPath }
      : await uploadZipToSupabaseStorage({
          workspaceId: auth.workspace.id,
          projectId,
          fileId,
          zipFilePath: permanentZipPath,
        });

    const now = new Date().toISOString();

    await withTransaction(async (tx) => {
      await tx.run(
        `UPDATE project_files SET status = 'superseded' WHERE project_id = ? AND workspace_id = ? AND status = 'active'`,
        projectId,
        auth.workspace.id
      );

      await tx.run(
        `INSERT INTO project_files (
          id, workspace_id, project_id, original_filename, archive_path, extract_dir,
          storage_backend, storage_object_path,
          archive_size_bytes, extracted_files_count, extracted_size_bytes, sha256, status, uploaded_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
        fileId,
        auth.workspace.id,
        projectId,
        originalFilename,
        permanentZipPath,
        extractDir,
        storageResult.backend,
        storageResult.objectPath,
        archiveSizeBytes,
        fileCount,
        extractedBytes,
        sha256,
        auth.user.id,
        now
      );

      await tx.run('UPDATE projects SET updated_at = ? WHERE id = ?', now, projectId);
    });

    void logActivity({
      workspaceId: auth.workspace.id,
      userId: auth.user.id,
      userName: auth.user.name,
      action: 'project.upload_archive',
      resourceType: 'project_file',
      resourceId: fileId,
      result: 'success',
      metadata: {
        projectId,
        filename: originalFilename,
        filesCount: fileCount,
        extractedBytes,
        storageBackend: storageResult.backend,
      },
    });

    return {
      id: fileId,
      projectId,
      originalFilename,
      archiveSizeBytes,
      extractedFilesCount: fileCount,
      extractedSizeBytes: extractedBytes,
      sha256,
      storageBackend: storageResult.backend,
      storageObjectPath: storageResult.objectPath,
      status: 'active',
      uploadedBy: auth.user.name,
      createdAt: now,
    };
  } catch (err) {
    if (fs.existsSync(projectRoot)) {
      fs.rmSync(projectRoot, { recursive: true, force: true });
    }
    if (fs.existsSync(tempFilePath)) {
      fs.rmSync(tempFilePath, { force: true });
    }
    if (existingStorageObjectPath) {
      await deleteZipFromSupabaseStorage(existingStorageObjectPath).catch(() => {});
    }
    void logActivity({
      workspaceId: auth.workspace.id,
      userId: auth.user.id,
      userName: auth.user.name,
      action: 'project.upload_archive',
      resourceType: 'project',
      resourceId: projectId,
      result: 'failure',
      metadata: {
        filename: originalFilename,
        reason: err instanceof Error ? err.message : 'Archive validation failed',
      },
    });
    throw err;
  }
}

export async function processProjectZipUploadFromStorage(params: {
  auth: AuthContext;
  projectId: string;
  fileId: string;
  originalFilename: string;
  storageObjectPath: string;
}): Promise<ProjectFileDTO> {
  const tempDir = getWritableStorageSubdir('tmp', 'stp-tmp');
  const tempFilePath = path.join(tempDir, params.fileId + '-' + generateId('tmp') + '.zip');

  try {
    await downloadZipToFileFromSupabaseStorage(params.storageObjectPath, tempFilePath);
    const archiveSizeBytes = fs.statSync(tempFilePath).size;
    return await processProjectZipUpload({
      auth: params.auth,
      projectId: params.projectId,
      fileId: params.fileId,
      tempFilePath,
      originalFilename: params.originalFilename,
      archiveSizeBytes,
      existingStorageObjectPath: params.storageObjectPath,
    });
  } catch (error) {
    if (fs.existsSync(tempFilePath)) fs.rmSync(tempFilePath, { force: true });
    await deleteZipFromSupabaseStorage(params.storageObjectPath).catch(() => {});
    throw error;
  }
}

export async function listProjectFiles(workspaceId: string, projectId: string): Promise<ProjectFileDTO[]> {
  const db = getDb();
  const rows = await db.all<{
    id: string;
    project_id: string;
    original_filename: string;
    archive_size_bytes: number;
    extracted_files_count: number;
    extracted_size_bytes: number;
    sha256: string;
    storage_backend: 'supabase' | 'local_temp';
    storage_object_path: string | null;
    status: 'active' | 'superseded' | 'rejected';
    uploader_name: string;
    created_at: string;
  }>(
    `SELECT pf.*, u.name as uploader_name
     FROM project_files pf
     JOIN users u ON u.id = pf.uploaded_by
     WHERE pf.workspace_id = ? AND pf.project_id = ?
     ORDER BY pf.created_at DESC`,
    workspaceId,
    projectId
  );

  return rows.map((r) => ({
    id: r.id,
    projectId: r.project_id,
    originalFilename: r.original_filename,
    archiveSizeBytes: Number(r.archive_size_bytes),
    extractedFilesCount: Number(r.extracted_files_count),
    extractedSizeBytes: Number(r.extracted_size_bytes),
    sha256: r.sha256,
    storageBackend: r.storage_backend || 'local_temp',
    storageObjectPath: r.storage_object_path ?? null,
    status: r.status,
    uploadedBy: r.uploader_name,
    createdAt: r.created_at,
  }));
}

export async function getActiveProjectArchiveInfo(
  workspaceId: string,
  projectId: string
): Promise<{
  extractDir: string | null;
  zipFilePath: string | null;
  storageBackend: 'supabase' | 'local_temp';
  storageObjectPath: string | null;
} | null> {
  const db = getDb();
  const row = await db.get<{
    id: string;
    archive_path: string;
    extract_dir: string;
    storage_backend: 'supabase' | 'local_temp';
    storage_object_path: string | null;
  }>(
    `SELECT id, archive_path, extract_dir, storage_backend, storage_object_path
     FROM project_files
     WHERE workspace_id = ? AND project_id = ? AND status = 'active'
     ORDER BY created_at DESC LIMIT 1`,
    workspaceId,
    projectId
  );

  if (!row) return null;

  let resolvedArchivePath = row.archive_path;
  let resolvedExtractDir = row.extract_dir;

  if (!fs.existsSync(resolvedArchivePath) || !fs.existsSync(resolvedExtractDir)) {
    const dynamicRoot = path.join(getStorageRoot(), workspaceId, projectId, row.id);
    const dynamicZipPath = path.join(dynamicRoot, 'source.zip');
    const dynamicExtractDir = path.join(dynamicRoot, 'extracted');

    if (fs.existsSync(dynamicZipPath) && fs.existsSync(dynamicExtractDir)) {
      resolvedArchivePath = dynamicZipPath;
      resolvedExtractDir = dynamicExtractDir;
    } else if (row.storage_backend === 'supabase' && row.storage_object_path) {
      if (!fs.existsSync(dynamicRoot)) {
        fs.mkdirSync(dynamicRoot, { recursive: true, mode: 0o750 });
      }
      await downloadZipToFileFromSupabaseStorage(row.storage_object_path, dynamicZipPath);
      if (fs.existsSync(dynamicExtractDir)) {
        fs.rmSync(dynamicExtractDir, { recursive: true, force: true });
      }
      await validateAndExtractZip(dynamicZipPath, dynamicExtractDir);
      resolvedArchivePath = dynamicZipPath;
      resolvedExtractDir = dynamicExtractDir;
    }
  }

  return {
    extractDir: fs.existsSync(resolvedExtractDir) ? resolvedExtractDir : null,
    zipFilePath: fs.existsSync(resolvedArchivePath) ? resolvedArchivePath : null,
    storageBackend: row.storage_backend || 'local_temp',
    storageObjectPath: row.storage_object_path ?? null,
  };
}
