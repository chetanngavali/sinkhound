import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_IGNORE_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  'coverage',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.venv',
  'venv',
  'env',
  'target',
  'vendor',
  '.idea',
  '.vscode',
  '.cache',
  'Pods',
  '.gradle',
  'bin',
  'obj',
]);

// Note: 'bin' is commonly used for CLI entrypoints in npm packages!
// Remove 'bin' from default ignore so npm packages' CLI files ARE scanned.
DEFAULT_IGNORE_DIRS.delete('bin');

export const DEFAULT_IGNORE_FILES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'Cargo.lock',
  'poetry.lock',
  'Pipfile.lock',
  'Gemfile.lock',
  'composer.lock',
  'go.sum',
  'shrinkwrap.yaml',
  'npm-shrinkwrap.json',
]);

export const DEFAULT_IGNORE_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.svg',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp3', '.mp4', '.wav', '.ogg', '.flac', '.avi', '.mov', '.mkv', '.webm',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar', '.jar', '.war',
  '.class', '.pyc', '.pyo', '.pyd', '.so', '.dll', '.exe', '.dylib', '.o', '.a',
  '.wasm', '.db', '.sqlite', '.sqlite3', '.map', '.lock', '.pem.pub',
  '.parquet', '.avro', '.feather',
]);

const EXTENSION_TO_LANGUAGE = {
  '.js': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.jsx': 'javascript',
  '.ts': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.tsx': 'typescript',
  '.py': 'python',
  '.pyw': 'python',
  '.php': 'php',
  '.phtml': 'php',
  '.go': 'go',
  '.java': 'java',
  '.kt': 'java',
  '.kts': 'java',
  '.scala': 'java',
  '.rb': 'ruby',
  '.erb': 'ruby',
  '.c': 'c',
  '.h': 'c',
  '.cc': 'cpp',
  '.cpp': 'cpp',
  '.cxx': 'cpp',
  '.hpp': 'cpp',
  '.cs': 'csharp',
  '.rs': 'rust',
  '.sh': 'shell',
  '.bash': 'shell',
  '.zsh': 'shell',
  '.yml': 'yaml',
  '.yaml': 'yaml',
  '.json': 'json',
  '.jsonc': 'json',
  '.toml': 'toml',
  '.ini': 'config',
  '.cfg': 'config',
  '.conf': 'config',
  '.properties': 'config',
  '.xml': 'xml',
  '.plist': 'xml',
  '.html': 'html',
  '.htm': 'html',
  '.vue': 'javascript',
  '.svelte': 'javascript',
  '.css': 'css',
  '.scss': 'css',
  '.sql': 'sql',
  '.tf': 'terraform',
  '.tfvars': 'terraform',
  '.hcl': 'terraform',
  '.graphql': 'graphql',
  '.gql': 'graphql',
};

/**
 * Determine the logical language identifier for a file path.
 * @param {string} filePath
 * @returns {string}
 */
export function detectLanguage(filePath) {
  const base = path.basename(filePath);
  const lower = base.toLowerCase();

  if (lower === 'dockerfile' || lower.startsWith('dockerfile.')) return 'dockerfile';
  if (lower === '.env' || lower.startsWith('.env.')) return 'env';
  if (lower === '.npmrc' || lower === '.pypirc' || lower === '.netrc') return 'config';
  if (lower === 'jenkinsfile') return 'java';
  if (lower === 'makefile' || lower === 'gemfile' || lower === 'rakefile') {
    return lower === 'makefile' ? 'shell' : 'ruby';
  }
  if (lower.endsWith('.env')) return 'env';
  if (lower.endsWith('.config.js') || lower.endsWith('.config.ts') || lower.endsWith('.config.mjs')) {
    return 'javascript';
  }

  const ext = path.extname(lower);
  return EXTENSION_TO_LANGUAGE[ext] || 'unknown';
}

/**
 * Convert a single .gitignore / glob pattern into a RegExp matcher.
 * @param {string} rawPattern
 * @returns {{ regex: RegExp, negated: boolean, dirOnly: boolean } | null}
 */
function compileGlob(rawPattern) {
  let pattern = rawPattern.trim();
  if (!pattern || pattern.startsWith('#')) return null;

  let negated = false;
  if (pattern.startsWith('!')) {
    negated = true;
    pattern = pattern.slice(1);
  }
  if (!pattern) return null;

  let dirOnly = false;
  if (pattern.endsWith('/')) {
    dirOnly = true;
    pattern = pattern.slice(0, -1);
  }

  const anchored = pattern.startsWith('/') || pattern.includes('/');
  if (pattern.startsWith('/')) {
    pattern = pattern.slice(1);
  }

  let re = '';
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          re += '(?:.*/)?';
          i += 2;
        } else {
          re += '.*';
          i += 1;
        }
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else if ('.+^${}()|[]\\'.includes(ch)) {
      re += `\\${ch}`;
    } else {
      re += ch;
    }
  }

  const prefix = anchored ? '^' : '(?:^|/)';
  const suffix = dirOnly ? '(?:/|$)' : '(?:/|$)';
  return { regex: new RegExp(`${prefix}${re}${suffix}`), negated, dirOnly };
}

function loadGitignoreMatchers(dirPath, rootDir) {
  const ignoreFile = path.join(dirPath, '.gitignore');
  if (!fs.existsSync(ignoreFile)) return [];
  try {
    const relDir = path.relative(rootDir, dirPath).replace(/\\/g, '/');
    const lines = fs.readFileSync(ignoreFile, 'utf8').split(/\r?\n/);
    const matchers = [];
    for (const line of lines) {
      const compiled = compileGlob(line);
      if (compiled) {
        matchers.push({ ...compiled, base: relDir });
      }
    }
    return matchers;
  } catch {
    return [];
  }
}

function isIgnoredByMatchers(relPath, isDir, matchers) {
  let ignored = false;
  for (const m of matchers) {
    let target = relPath;
    if (m.base) {
      if (!relPath.startsWith(`${m.base}/`) && relPath !== m.base) continue;
      target = relPath.slice(m.base.length + 1);
    }
    if (!target) continue;
    if (m.dirOnly && !isDir && !target.includes('/')) continue;
    if (m.regex.test(target) || (isDir && m.regex.test(`${target}/`))) {
      ignored = !m.negated;
    }
  }
  return ignored;
}

/**
 * Quick check to skip binary files by scanning the first 512 bytes for NUL.
 * @param {string} filePath
 * @returns {boolean}
 */
export function isBinaryFile(filePath) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(512);
    const bytesRead = fs.readSync(fd, buf, 0, 512, 0);
    for (let i = 0; i < bytesRead; i += 1) {
      if (buf[i] === 0) return true;
    }
    return false;
  } catch {
    return true;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }
}

/**
 * Recursively collect scannable source files from a file or directory target.
 * @param {string} targetPath
 * @param {object} [options]
 * @param {string[]} [options.exclude=[]]
 * @param {boolean} [options.useGitignore=true]
 * @param {number} [options.maxFileSize=1048576]
 * @returns {{ rootDir: string, files: Array<{ path: string, relativePath: string, language: string, size: number }>, skipped: number }}
 */
export function walkTarget(targetPath, options = {}) {
  const {
    exclude = [],
    useGitignore = true,
    maxFileSize = 1024 * 1024,
  } = options;

  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Target path does not exist: ${resolved}`);
  }

  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    const rootDir = path.dirname(resolved);
    if (stat.size > maxFileSize || isBinaryFile(resolved)) {
      return { rootDir, files: [], skipped: 1 };
    }
    return {
      rootDir,
      files: [{
        path: resolved,
        relativePath: path.basename(resolved),
        language: detectLanguage(resolved),
        size: stat.size,
      }],
      skipped: 0,
    };
  }

  const rootDir = resolved;
  const customMatchers = exclude
    .map((p) => compileGlob(String(p)))
    .filter(Boolean)
    .map((m) => ({ ...m, base: '' }));

  const files = [];
  let skipped = 0;

  function visit(currentDir, inheritedMatchers) {
    let matchers = inheritedMatchers;
    if (useGitignore) {
      const local = loadGitignoreMatchers(currentDir, rootDir);
      if (local.length > 0) {
        matchers = [...inheritedMatchers, ...local];
      }
    }

    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      skipped += 1;
      return;
    }

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');

      if (entry.isSymbolicLink()) {
        skipped += 1;
        continue;
      }

      if (entry.isDirectory()) {
        if (DEFAULT_IGNORE_DIRS.has(entry.name)) {
          skipped += 1;
          continue;
        }
        if (isIgnoredByMatchers(relPath, true, customMatchers)) {
          skipped += 1;
          continue;
        }
        if (useGitignore && isIgnoredByMatchers(relPath, true, matchers)) {
          skipped += 1;
          continue;
        }
        visit(fullPath, matchers);
        continue;
      }

      if (!entry.isFile()) continue;

      const lower = entry.name.toLowerCase();
      if (DEFAULT_IGNORE_FILES.has(entry.name) || lower.endsWith('.min.js') || lower.endsWith('.min.css')) {
        skipped += 1;
        continue;
      }

      // Allow .env and dotfiles containing secrets to be scanned even if gitignored!
      const isEnvFile = lower === '.env' || lower.startsWith('.env.') || lower.endsWith('.env');
      const ext = path.extname(lower);
      if (DEFAULT_IGNORE_EXTS.has(ext)) {
        skipped += 1;
        continue;
      }

      if (isIgnoredByMatchers(relPath, false, customMatchers)) {
        skipped += 1;
        continue;
      }
      if (!isEnvFile && useGitignore && isIgnoredByMatchers(relPath, false, matchers)) {
        skipped += 1;
        continue;
      }

      let fileStat;
      try {
        fileStat = fs.statSync(fullPath);
      } catch {
        skipped += 1;
        continue;
      }

      if (fileStat.size > maxFileSize || fileStat.size === 0) {
        skipped += 1;
        continue;
      }

      if (isBinaryFile(fullPath)) {
        skipped += 1;
        continue;
      }

      files.push({
        path: fullPath,
        relativePath: relPath,
        language: detectLanguage(fullPath),
        size: fileStat.size,
      });
    }
  }

  visit(rootDir, []);
  files.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  return { rootDir, files, skipped };
}
