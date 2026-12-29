/**
 * Bounds checking, off-by-one, use-after-free, double-free, and null-deref indicators.
 */

const OFF_BY_ONE_RE = /\bfor\s*\([^;]*;\s*[a-zA-Z_]\w*\s*<=\s*(?:sizeof\s*\([^)]+\)|[a-zA-Z_]\w*(?:len|size|count))\s*;/i;
const FREE_RE = /\bfree\s*\(\s*([a-zA-Z_]\w*)\s*\)/;

/**
 * Inspect bounds checks and memory-lifetime hazards around `targetLine`.
 * @param {string[]} codeLines
 * @param {number} targetLine 1-indexed
 */
export function analyzeBoundsAndLifetime(codeLines, targetLine) {
  const idx = Math.max(0, targetLine - 1);
  const start = Math.max(0, idx - 20);
  const end = Math.min(codeLines.length - 1, idx + 5);
  const issues = [];
  const freedAt = new Map(); // varName -> line

  for (let i = start; i <= end; i += 1) {
    const line = codeLines[i] ?? '';

    if (OFF_BY_ONE_RE.test(line)) {
      issues.push({
        kind: 'off-by-one',
        line: i + 1,
        detail: `Loop condition uses inclusive "<=" against buffer/length bound (${line.trim().slice(0, 64)}).`,
      });
    }

    const freeMatch = FREE_RE.exec(line);
    if (freeMatch) {
      const ptr = freeMatch[1];
      if (freedAt.has(ptr)) {
        issues.push({
          kind: 'double-free',
          line: i + 1,
          detail: `Pointer "${ptr}" freed again on line ${i + 1} after free on line ${freedAt.get(ptr)}.`,
        });
      } else {
        freedAt.set(ptr, i + 1);
      }
      continue;
    }

    // Check use-after-free on lines strictly after free(ptr) if not reassigned to NULL
    for (const [ptr, fLine] of freedAt.entries()) {
      const reassignRe = new RegExp(`\\b${ptr}\\s*=\\s*(?:NULL|nullptr|0|malloc|calloc|realloc|new\\b)`);
      if (reassignRe.test(line)) {
        freedAt.delete(ptr);
        continue;
      }
      const useRe = new RegExp(`(?:\\*\\s*${ptr}\\b|\\b${ptr}\\s*->|\\b${ptr}\\s*\\[)`);
      if (i + 1 > fLine && useRe.test(line)) {
        issues.push({
          kind: 'use-after-free',
          line: i + 1,
          detail: `Pointer "${ptr}" dereferenced on line ${i + 1} after being freed on line ${fLine}.`,
        });
      }
    }
  }

  return {
    hasOffByOne: issues.some((x) => x.kind === 'off-by-one'),
    hasUseAfterFree: issues.some((x) => x.kind === 'use-after-free'),
    hasDoubleFree: issues.some((x) => x.kind === 'double-free'),
    issues,
  };
}
