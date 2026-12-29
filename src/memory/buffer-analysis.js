/**
 * Buffer capacity extraction for C/C++ memory-safety verification.
 */

/**
 * Extract known stack and heap buffer capacities declared in `codeLines`.
 * @param {string[]} codeLines
 * @returns {Map<string, { capacity: number | null, expr: string, kind: 'stack' | 'heap', line: number }>}
 */
export function extractBufferCapacities(codeLines) {
  const buffers = new Map();
  const stackRe = /\b(?:char|unsigned\s+char|uint8_t|wchar_t)\s+([a-zA-Z_]\w*)\s*\[\s*(\d+)\s*\]/;
  const mallocNumRe = /\b([a-zA-Z_]\w*)\s*=\s*(?:\([^)]+\)\s*)?malloc\s*\(\s*(\d+)\s*\)/;
  const mallocExprRe = /\b([a-zA-Z_]\w*)\s*=\s*(?:\([^)]+\)\s*)?(?:malloc|calloc|realloc)\s*\(([^;)]+)\)/;
  const newArrRe = /\b([a-zA-Z_]\w*)\s*=\s*new\s+(?:char|uint8_t|unsigned\s+char)\s*\[\s*(\d+)\s*\]/;

  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i] ?? '';
    let m = stackRe.exec(line);
    if (m) {
      buffers.set(m[1], {
        capacity: Number(m[2]),
        expr: `${m[2]} bytes (stack)`,
        kind: 'stack',
        line: i + 1,
      });
      continue;
    }

    m = newArrRe.exec(line);
    if (m) {
      buffers.set(m[1], {
        capacity: Number(m[2]),
        expr: `${m[2]} bytes (heap new[])`,
        kind: 'heap',
        line: i + 1,
      });
      continue;
    }

    m = mallocNumRe.exec(line);
    if (m) {
      buffers.set(m[1], {
        capacity: Number(m[2]),
        expr: `${m[2]} bytes (malloc)`,
        kind: 'heap',
        line: i + 1,
      });
      continue;
    }

    m = mallocExprRe.exec(line);
    if (m) {
      buffers.set(m[1], {
        capacity: null,
        expr: m[2].trim(),
        kind: 'heap',
        line: i + 1,
      });
    }
  }

  return buffers;
}

/**
 * Resolve known string literal length (including NUL terminator).
 * @param {string} expr
 * @returns {number | null}
 */
export function resolveLiteralLength(expr) {
  const m = /^\s*"((?:\\.|[^"\\])*)"\s*$/.exec(String(expr || ''));
  if (!m) return null;
  // Unescape simple sequences like \n, \t, \\, \" for byte count estimate
  const unescaped = m[1].replace(/\\./g, 'x');
  return unescaped.length + 1;
}
