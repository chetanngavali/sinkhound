import fs from 'node:fs';
import path from 'node:path';

export const CONFIG_FILENAMES = [
  '.sinkhoundrc.json',
  '.sinkhoundrc',
  'sinkhound.config.json',
];

export const DEFAULT_CONFIG = {
  minSeverity: 'info',
  failOn: 'high',
  format: 'pretty',
  categories: [],
  includeRules: [],
  excludeRules: [],
  exclude: [],
  useGitignore: true,
  maxFileSize: 1024 * 1024,
  showSecrets: false,
  baseline: null,
};

/**
 * Load configuration from an explicit path or discover one in the target directory.
 * @param {string} rootDir
 * @param {string | null} [explicitPath]
 * @returns {{ config: object, configPath: string | null }}
 */
export function loadConfig(rootDir, explicitPath = null) {
  let candidate = null;

  if (explicitPath) {
    const resolved = path.resolve(explicitPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Config file not found: ${resolved}`);
    }
    candidate = resolved;
  } else {
    for (const filename of CONFIG_FILENAMES) {
      const full = path.join(rootDir, filename);
      if (fs.existsSync(full)) {
        candidate = full;
        break;
      }
    }
  }

  if (!candidate) {
    return { config: { ...DEFAULT_CONFIG }, configPath: null };
  }

  let parsed;
  try {
    const raw = fs.readFileSync(candidate, 'utf8');
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Failed to parse config file ${candidate}: ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid config file ${candidate}: expected a JSON object.`);
  }

  return {
    config: {
      ...DEFAULT_CONFIG,
      ...parsed,
    },
    configPath: candidate,
  };
}

/**
 * Generate a starter .sinkhoundrc.json file content.
 * @returns {string}
 */
export function createStarterConfig() {
  return JSON.stringify(
    {
      minSeverity: 'low',
      failOn: 'high',
      format: 'pretty',
      useGitignore: true,
      showSecrets: false,
      exclude: [
        '**/*.test.js',
        '**/*.spec.ts',
        'test/fixtures/**',
      ],
      excludeRules: [],
      categories: [],
    },
    null,
    2,
  ) + '\n';
}
