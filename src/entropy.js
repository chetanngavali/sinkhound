/**
 * Shannon entropy and secret heuristic helpers.
 * Helps distinguish real leaked credentials from placeholders and masks
 * sensitive values before rendering them in terminal/CI logs.
 */

const PLACEHOLDER_PATTERNS = [
  /^(?:your|my|sample|example|demo|test|fake|dummy|mock|placeholder|changeme|change[_-]?me|replace[_-]?me|todo|fixme|none|null|undefined|empty|secret|password|token|apikey|api[_-]?key)/i,
  /(?:example|placeholder|your[_-]?key|your[_-]?token|your[_-]?secret|insert[_-]?here|replace[_-]?with|changeme|dummy|todo)/i,
  /^<[^>]+>$/,
  /^\$\{[^}]+\}$/,
  /^\{\{[^}]+\}\}$/,
  /^%[A-Z0-9_]+%$/,
  /^(.)\1{5,}$/,
  /^[xX*._-]{6,}$/,
  /^(?:123456|abcdef|qwerty|password|letmein|admin123)/i,
  /^(?:https?:\/\/|localhost|127\.0\.0\.1)/i,
  /^(?:true|false|yes|no|on|off|dev|development|staging|prod|production)$/i,
];

/**
 * Compute Shannon entropy (bits per character) of a string.
 * @param {string} value
 * @returns {number}
 */
export function shannonEntropy(value) {
  if (!value || value.length === 0) return 0;
  const counts = new Map();
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  const len = value.length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Detect whether a candidate secret value is likely a harmless placeholder.
 * @param {string} value
 * @returns {boolean}
 */
export function isPlaceholderSecret(value) {
  const trimmed = String(value || '').trim();
  if (!trimmed || trimmed.length < 4) return true;
  for (const pattern of PLACEHOLDER_PATTERNS) {
    if (pattern.test(trimmed)) return true;
  }
  // Check for long repeated substrings (e.g. "abababababab")
  const half = Math.floor(trimmed.length / 2);
  if (half >= 3 && trimmed.slice(0, half) === trimmed.slice(half, half * 2)) {
    return true;
  }
  return false;
}

/**
 * Heuristic check for whether a literal value looks like a real secret.
 * @param {string} value
 * @param {object} [options]
 * @param {number} [options.minLength=12]
 * @param {number} [options.minEntropy=3.3]
 * @returns {boolean}
 */
export function looksLikeRealSecret(value, { minLength = 12, minEntropy = 3.3 } = {}) {
  const cleaned = String(value || '').trim();
  if (cleaned.length < minLength) return false;
  if (isPlaceholderSecret(cleaned)) return false;
  if (/\s/.test(cleaned)) return false;
  return shannonEntropy(cleaned) >= minEntropy;
}

/**
 * Mask a secret string so it can be displayed safely in logs and reports.
 * @param {string} raw
 * @returns {string}
 */
export function maskSecret(raw) {
  const value = String(raw || '');
  if (value.length <= 6) return '***';
  if (value.length <= 12) return `${value.slice(0, 2)}***${value.slice(-2)}`;
  const prefixLen = Math.min(6, Math.floor(value.length * 0.25));
  const suffixLen = 4;
  return `${value.slice(0, prefixLen)}...${value.slice(-suffixLen)}`;
}
