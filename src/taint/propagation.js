/**
 * Intra-file taint propagation engine for Sinkhound v2.0.
 *
 * Extends assignment tracking with object properties (`obj.prop = source`),
 * string concatenation/interpolation, and multi-hop provenance chains.
 * Reuses `detectSources` and `validateSanitizer` for context-aware checks.
 */

import { detectSources } from './sources.js';
import { validateSanitizer } from './sanitizers.js';

const ASSIGNMENT_PATTERNS = [
  /^\s*(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*(.+)/,
  /^\s*(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*(.+)/,
  /^\s*([a-zA-Z_$][\w$]*\.[a-zA-Z_$][\w$.]*)\s*=\s*(.+)/,
  /^\s*(\$[a-zA-Z_]\w*)\s*=\s*(.+)/,
  /^\s*([a-zA-Z_]\w*)\s*:?=\s*(.+)/,
];

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function findRef(expr, map) {
  for (const [name, info] of map.entries()) {
    const escaped = escapeRegex(name);
    const prefix = name.startsWith('$') ? '' : '\\b';
    const re = new RegExp(`${prefix}${escaped}\\b`);
    if (re.test(expr)) {
      return { name, ...info };
    }
  }
  return null;
}

/**
 * Track tainted variables and object properties across assignments and transforms.
 * @param {string[]} codeLines
 * @param {object} [options]
 * @param {number} [options.maxHops=6]
 * @param {string} [options.sinkContext='generic']
 */
export function propagateTaint(codeLines, { maxHops = 6, sinkContext = 'generic' } = {}) {
  const tainted = new Map();
  const assignments = [];

  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i] ?? '';
    for (const pattern of ASSIGNMENT_PATTERNS) {
      const m = pattern.exec(line);
      if (!m) continue;
      const lhs = m[1];
      const rhs = m[2];
      const names = lhs
        .split(',')
        .map((part) => part.split(':').pop().split('=')[0].trim())
        .filter((n) => /^[$a-zA-Z_][\w$.]*$/.test(n) && n.length >= 2);
      if (names.length > 0) {
        assignments.push({ line: i + 1, names, rhs });
      }
      break;
    }
  }

  // Pass 1: direct sources
  for (const a of assignments) {
    const sources = detectSources(a.rhs);
    if (sources.length === 0) continue;
    const src = sources[0];
    const san = validateSanitizer(a.rhs, sinkContext);
    for (const name of a.names) {
      if (!tainted.has(name)) {
        tainted.set(name, {
          line: a.line,
          sourceKind: src.kind,
          sourceMatch: src.match,
          sanitizer: san,
          steps: [{ line: a.line, expr: `${name} = ${src.match}` }],
        });
      }
    }
  }

  // Pass 2..N: multi-hop variable copies, object property flow, concatenation, template literals
  for (let hop = 0; hop < maxHops; hop += 1) {
    let added = false;
    for (const a of assignments) {
      const ref = findRef(a.rhs, tainted);
      if (!ref || a.line < ref.line) continue;
      const rhsSan = validateSanitizer(a.rhs, sinkContext);
      const effectiveSan =
        rhsSan.status === 'effective'
          ? rhsSan
          : rhsSan.status !== 'none'
            ? rhsSan
            : ref.sanitizer;
      for (const name of a.names) {
        if (!tainted.has(name)) {
          tainted.set(name, {
            line: a.line,
            sourceKind: ref.sourceKind,
            sourceMatch: ref.sourceMatch,
            sanitizer: effectiveSan,
            steps: [...ref.steps, { line: a.line, expr: `${name} = ${a.rhs.trim().slice(0, 64)}` }],
          });
          added = true;
        }
      }
    }
    if (!added) break;
  }

  return tainted;
}

/**
 * Find the first propagated tainted symbol referenced in `expr`.
 * @param {string} expr
 * @param {Map<string, object>} taintedMap
 */
export function findPropagatedTaint(expr, taintedMap) {
  if (!expr || !taintedMap || taintedMap.size === 0) return null;
  return findRef(expr, taintedMap);
}
