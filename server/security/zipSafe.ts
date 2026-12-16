import AdmZip from 'adm-zip';
import fs from 'fs';
import path from 'path';
import type { ParsedSourceFile } from '../types.ts';

export const MAX_ZIP_BYTES = 25 * 1024 * 1024; // 25 MB compressed
export const MAX_UNCOMPRESSED_BYTES = 60 * 1024 * 1024; // 60 MB uncompressed
export const MAX_FILE_COUNT = 1500;
export const MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024; // 2 MB per source file

const IGNORED_SEGMENTS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'venv',
  '.venv',
  'env',
  '__pycache__',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  '.pytest_cache',
  '.mypy_cache',
  'target',
  'vendor',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg',
  '.pdf', '.zip', '.tar', '.gz', '.7z', '.rar',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm',
  '.pyc', '.pyo', '.class', '.o', '.a',
  '.woff', '.woff2', '.ttf', '.eot', '.mp3', '.mp4', '.mov',
  '.db', '.sqlite', '.sqlite3',
]);

const SUPPORTED_SOURCE_EXTENSIONS: Record<string, ParsedSourceFile['language']> = {
  '.py': 'python',
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
};

export interface ZipValidationResult {
  safeFiles: ParsedSourceFile[];
  ignoredCount: number;
  rejectedEntries: string[];
  totalUncompressedBytes: number;
}

export function isUnsafeZipEntryPath(entryName: string): boolean {
  if (!entryName || entryName.includes('\0')) return true;
  const normalized = entryName.replace(/\\/g, '/');
  if (normalized.startsWith('/') || /^[A-Za-z]:/.test(normalized)) return true;
  const segments = normalized.split('/').filter(Boolean);
  if (segments.some((s) => s === '..')) return true;
  return false;
}

export function shouldIgnoreEntry(entryName: string): boolean {
  const normalized = entryName.replace(/\\/g, '/');
  const segments = normalized.split('/').filter(Boolean);
  if (segments.some((seg) => IGNORED_SEGMENTS.has(seg))) {
    return true;
  }
  const ext = path.posix.extname(normalized).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) {
    return true;
  }
  return false;
}

export function validateZipMagicBytes(buffer: Buffer): boolean {
  if (buffer.length < 4) return false;
  // PK\x03\x04 or empty zip PK\x05\x06
  return (
    (buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03 && buffer[3] === 0x04) ||
    (buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x05 && buffer[3] === 0x06)
  );
}

export function safeExtractZipToWorkspace(
  zipBuffer: Buffer,
  workspaceRoot: string,
  allowedLanguages?: string[]
): ZipValidationResult {
  if (zipBuffer.length > MAX_ZIP_BYTES) {
    throw new Error(`ZIP archive exceeds maximum allowed size of ${MAX_ZIP_BYTES / (1024 * 1024)} MB.`);
  }
  if (!validateZipMagicBytes(zipBuffer)) {
    throw new Error('Invalid ZIP file header. Please upload a valid .zip archive.');
  }

  const resolvedBase = path.resolve(workspaceRoot);
  fs.mkdirSync(resolvedBase, { recursive: true });

  const zip = new AdmZip(zipBuffer);
  const entries = zip.getEntries();

  if (entries.length > MAX_FILE_COUNT) {
    throw new Error(`ZIP archive contains ${entries.length} entries, exceeding the ${MAX_FILE_COUNT} file limit.`);
  }

  let totalUncompressedBytes = 0;
  let ignoredCount = 0;
  const rejectedEntries: string[] = [];
  const safeFiles: ParsedSourceFile[] = [];

  for (const entry of entries) {
    if (entry.isDirectory) continue;

    const rawName = entry.entryName.replace(/\\/g, '/');
    if (isUnsafeZipEntryPath(rawName)) {
      rejectedEntries.push(rawName);
      throw new Error(`Security violation: unsafe path traversal detected in archive entry "${rawName}".`);
    }

    // Skip symlinks (external attr mode 0120000)
    const unixMode = (entry.header.attr >>> 16) & 0o170000;
    if (unixMode === 0o120000) {
      rejectedEntries.push(rawName);
      continue;
    }

    if (shouldIgnoreEntry(rawName)) {
      ignoredCount++;
      continue;
    }

    const declaredSize = entry.header.size;
    if (declaredSize > MAX_SINGLE_FILE_BYTES) {
      ignoredCount++;
      continue;
    }

    const data = entry.getData();
    totalUncompressedBytes += data.length;
    if (totalUncompressedBytes > MAX_UNCOMPRESSED_BYTES) {
      throw new Error('ZIP archive uncompressed content exceeds 60 MB safety limit.');
    }

    // Double-check resolved path confinement with trailing separator
    const targetPath = path.resolve(resolvedBase, rawName);
    if (!targetPath.startsWith(resolvedBase + path.sep)) {
      throw new Error(`Security violation: resolved path escaped extraction root for "${rawName}".`);
    }

    // Check binary null-byte heuristic
    if (data.subarray(0, 1024).includes(0)) {
      ignoredCount++;
      continue;
    }

    const ext = path.posix.extname(rawName).toLowerCase();
    const language = SUPPORTED_SOURCE_EXTENSIONS[ext] || 'other';
    if (language === 'other') {
      ignoredCount++;
      continue;
    }

    if (allowedLanguages && allowedLanguages.length > 0) {
      const normalizedAllowed = new Set(allowedLanguages.map((l) => l.toLowerCase()));
      const langAllowed =
        normalizedAllowed.has(language) ||
        (language === 'javascript' && normalizedAllowed.has('typescript')) ||
        (language === 'typescript' && normalizedAllowed.has('javascript'));
      if (!langAllowed) {
        ignoredCount++;
        continue;
      }
    }

    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, data, { mode: 0o600 });

    const content = data.toString('utf8');
    const basename = path.posix.basename(rawName).toLowerCase();
    const isTest =
      basename.startsWith('test_') ||
      basename.endsWith('_test.py') ||
      basename.endsWith('.test.ts') ||
      basename.endsWith('.test.tsx') ||
      basename.endsWith('.test.js') ||
      basename.endsWith('.spec.ts') ||
      basename.endsWith('.spec.js') ||
      rawName.toLowerCase().includes('/tests/') ||
      rawName.toLowerCase().startsWith('tests/');

    safeFiles.push({
      file_path: rawName,
      language,
      line_count: content.split('\n').length,
      content,
      is_test: isTest,
    });
  }

  return {
    safeFiles,
    ignoredCount,
    rejectedEntries,
    totalUncompressedBytes,
  };
}
