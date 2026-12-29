/**
 * Allocation size and under-allocation analysis for C/C++.
 */

const MALLOC_STRLEN_NO_NUL_RE = /\bmalloc\s*\(\s*strlen\s*\(\s*([^)]+)\s*\)\s*\)/;
const ALLOC_CALL_RE = /\b([a-zA-Z_]\w*)\s*=\s*(?:\([^)]+\)\s*)?(malloc|calloc|realloc)\s*\(([^;)]+)\)/;

/**
 * Inspect allocation calls near `targetLine` for under-allocation and unchecked NULL.
 * @param {string[]} codeLines
 * @param {number} targetLine 1-indexed
 */
export function analyzeAllocations(codeLines, targetLine) {
  const idx = Math.max(0, targetLine - 1);
  const start = Math.max(0, idx - 10);
  const issues = [];

  for (let i = start; i <= idx; i += 1) {
    const line = codeLines[i] ?? '';
    const m = MALLOC_STRLEN_NO_NUL_RE.exec(line);
    if (m) {
      issues.push({
        kind: 'under-allocation-missing-nul',
        line: i + 1,
        detail: `malloc(strlen(${m[1].trim()})) omits +1 byte for trailing NUL terminator.`,
      });
    }

    const alloc = ALLOC_CALL_RE.exec(line);
    if (alloc) {
      const ptr = alloc[1];
      const nextSlice = codeLines.slice(i + 1, Math.min(codeLines.length, i + 5)).join('\n');
      const hasNullCheck = new RegExp(`if\\s*\\(\\s*!\\s*${ptr}\\b|if\\s*\\(\\s*${ptr}\\s*==\\s*(?:NULL|nullptr|0)`).test(nextSlice);
      if (!hasNullCheck && nextSlice.includes(ptr)) {
        issues.push({
          kind: 'unchecked-allocation',
          line: i + 1,
          detail: `Allocation result "${ptr}" may be used without checking for NULL.`,
        });
      }
    }
  }

  return {
    hasUnderAllocation: issues.some((x) => x.kind === 'under-allocation-missing-nul'),
    hasUncheckedAllocation: issues.some((x) => x.kind === 'unchecked-allocation'),
    issues,
  };
}
