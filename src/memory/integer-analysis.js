/**
 * Integer overflow, signedness, and narrowing analysis for C/C++.
 */

const NARROWING_DECL_RE = /\b(?:uint8_t|int8_t|uint16_t|int16_t|uint32_t|int32_t|short|unsigned\s+short|unsigned\s+char|int)\s+([a-zA-Z_]\w*)\s*=\s*(.+);/;
const NARROWING_CAST_RE = /\(\s*(?:uint8_t|int8_t|uint16_t|int16_t|uint32_t|int32_t|short|int)\s*\)\s*([a-zA-Z_][\w.]*)/;
const ALLOC_ARITH_RE = /\b(?:malloc|calloc|realloc)\s*\([^)]*(?:\+|\*)[^)]*\)/;

/**
 * Analyze integer overflow and narrowing indicators in a line or surrounding block.
 * @param {string[]} codeLines
 * @param {number} targetLine 1-indexed
 */
export function analyzeIntegers(codeLines, targetLine) {
  const idx = Math.max(0, targetLine - 1);
  const start = Math.max(0, idx - 15);
  const line = codeLines[idx] ?? '';
  const issues = [];

  if (ALLOC_ARITH_RE.test(line)) {
    const isMul = /\*/.test(line);
    issues.push({
      kind: isMul ? 'allocation-multiplication-overflow' : 'allocation-addition-overflow',
      line: targetLine,
      detail: `Arithmetic inside allocation call (${line.trim().slice(0, 72)}) may overflow without bounds check.`,
    });
  }

  for (let i = start; i <= idx; i += 1) {
    const text = codeLines[i] ?? '';
    const castMatch = NARROWING_CAST_RE.exec(text);
    if (castMatch && /(?:malloc|calloc|realloc|alloc|len|size|count)/i.test(text)) {
      issues.push({
        kind: 'integer-narrowing',
        line: i + 1,
        detail: `Narrowing cast to smaller integer type on "${castMatch[1]}" may truncate allocation or length value.`,
      });
      continue;
    }

    const declMatch = NARROWING_DECL_RE.exec(text);
    if (declMatch && /\b(?:size|len|count|bytes|num|n)\b/i.test(declMatch[2]) && /\b(?:size_t|ssize_t|uint64_t|int64_t|long|strlen)\b/.test(text)) {
      issues.push({
        kind: 'integer-narrowing',
        line: i + 1,
        detail: `Potential integer narrowing assignment to "${declMatch[1]}" from wider/size expression.`,
      });
    }
  }

  // Check if narrowing feeds the allocation on targetLine
  const affectsAllocation =
    /(?:malloc|calloc|realloc|new\s+\w+\[)/.test(line) &&
    issues.some((x) => x.kind === 'integer-narrowing');

  return {
    hasOverflowRisk: issues.some((x) => x.kind.startsWith('allocation-')),
    hasNarrowing: issues.some((x) => x.kind === 'integer-narrowing'),
    affectsAllocation,
    issues,
  };
}
