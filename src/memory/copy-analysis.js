/**
 * Copy and format-string operation analysis comparing source length
 * against destination buffer capacity.
 */

import { extractBufferCapacities, resolveLiteralLength } from './buffer-analysis.js';

const COPY_RE = /\b(strcpy|strcat|sprintf|vsprintf|strncpy|snprintf|memcpy|memmove)\s*\(([^;]*)\)/;
const FORMAT_STRING_DYNAMIC_RE = /\b(?:printf|fprintf|sprintf|snprintf|vsprintf|syslog)\s*\(\s*(?:[^,)]+,\s*)?([a-zA-Z_]\w*)\s*\)/;
const FORMAT_SPEC_RE = /^[-+ #0]*(\d+)?(?:\.(\d+))?(hh|h|ll|l|z|j|t)?([diuxXocsp])/;
const LITERAL_STRING_RE = /^\s*"((?:\\.|[^"\\])*)"\s*$/;

/**
 * Estimate maximum formatted output length (including trailing NUL byte) for
 * a constant C format string when all specifiers are bounded (integers, chars,
 * pointers, or precision-capped `%.Ns`). Returns `null` if any specifier is
 * unbounded (such as `%s` without precision) or input is not a string literal.
 * @param {string} fmtExpr
 * @returns {number | null}
 */
export function estimateMaxFormatLength(fmtExpr) {
  const m = LITERAL_STRING_RE.exec(String(fmtExpr || ''));
  if (!m) return null;
  const fmt = m[1].replace(/\\./g, 'x');
  let maxLen = 0;
  let i = 0;
  while (i < fmt.length) {
    if (fmt[i] !== '%') {
      maxLen += 1;
      i += 1;
      continue;
    }
    i += 1;
    if (i >= fmt.length) return null;
    if (fmt[i] === '%') {
      maxLen += 1;
      i += 1;
      continue;
    }
    const specMatch = FORMAT_SPEC_RE.exec(fmt.slice(i));
    if (!specMatch) return null;
    const width = specMatch[1] ? Number(specMatch[1]) : 0;
    const precision = specMatch[2] ? Number(specMatch[2]) : null;
    const lenMod = specMatch[3] || '';
    const conv = specMatch[4];

    if (conv === 's') {
      if (precision === null) return null; // unbounded %s
      maxLen += Math.max(width, precision);
    } else if (conv === 'c') {
      maxLen += Math.max(width, 1);
    } else if (conv === 'p') {
      maxLen += Math.max(width, 18);
    } else {
      // Integer conversion (%d, %i, %u, %x, %X, %o)
      const isWide = lenMod === 'l' || lenMod === 'll' || lenMod === 'z' || lenMod === 'j' || lenMod === 't';
      const baseMax = conv === 'o' ? (isWide ? 22 : 11) : (isWide ? 21 : 11);
      maxLen += Math.max(width, baseMax, precision || 0);
    }
    i += specMatch[0].length;
  }
  return maxLen + 1; // +1 for NUL terminator
}

/**
 * Analyze a copy or format operation on `targetLine`.
 * @param {string[]} codeLines
 * @param {number} targetLine 1-indexed
 */
export function analyzeCopyOperation(codeLines, targetLine) {
  const idx = Math.max(0, targetLine - 1);
  const line = codeLines[idx] ?? '';
  const m = COPY_RE.exec(line);
  if (!m) {
    // Check dynamic format string risk (e.g. printf(userInput))
    const fmt = FORMAT_STRING_DYNAMIC_RE.exec(line);
    if (fmt && !/^\s*"/.test(fmt[1])) {
      return {
        isCopyOp: false,
        hasFormatStringRisk: true,
        api: null,
        status: 'format-string-risk',
        destCapacity: null,
        sourceLength: null,
        detail: `Dynamic variable "${fmt[1]}" passed as format string.`,
      };
    }
    return {
      isCopyOp: false,
      hasFormatStringRisk: false,
      api: null,
      status: 'none',
      destCapacity: null,
      sourceLength: null,
      detail: 'No copy/format operation on line.',
    };
  }

  const api = m[1];
  const args = m[2].split(',').map((a) => a.trim());
  const dest = args[0] || '';
  const src = api === 'snprintf' ? (args[2] || '') : (args[1] || '');
  const buffers = extractBufferCapacities(codeLines.slice(0, idx + 1));
  const destInfo = buffers.get(dest);
  const destCapacity = destInfo ? destInfo.capacity : null;
  const srcLiteralLen = resolveLiteralLength(src);

  // Bounded copy with explicit sizeof/capacity arg
  if (api === 'snprintf' || api === 'strncpy') {
    return {
      isCopyOp: true,
      hasFormatStringRisk: false,
      api,
      status: 'bounded',
      destCapacity,
      sourceLength: srcLiteralLen,
      detail: `Bounded copy/format "${api}" used on "${dest}".`,
    };
  }

  // Constant sprintf() format string: compute bounded max output width vs destination capacity
  if (api === 'sprintf') {
    const maxFmtLen = estimateMaxFormatLength(src);
    if (destCapacity !== null && maxFmtLen !== null) {
      if (maxFmtLen > destCapacity) {
        return {
          isCopyOp: true,
          hasFormatStringRisk: false,
          api,
          status: 'overflow',
          destCapacity,
          sourceLength: maxFmtLen,
          detail: `sprintf constant format ${src} can expand up to ${maxFmtLen} bytes (incl. NUL), exceeding "${dest}" capacity (${destCapacity} bytes).`,
        };
      }
      return {
        isCopyOp: true,
        hasFormatStringRisk: false,
        api,
        status: 'fits',
        destCapacity,
        sourceLength: maxFmtLen,
        detail: `sprintf constant format ${src} with bounded specifier(s) needs at most ${maxFmtLen} bytes; "${dest}" capacity (${destCapacity} bytes) is sufficient.`,
      };
    }
    if (destCapacity !== null && maxFmtLen === null) {
      if (destCapacity <= 32) {
        return {
          isCopyOp: true,
          hasFormatStringRisk: false,
          api,
          status: 'overflow',
          destCapacity,
          sourceLength: null,
          detail: `sprintf formats unbounded/dynamic arguments into small fixed buffer "${dest}" (${destCapacity} bytes) without length bound.`,
        };
      }
      return {
        isCopyOp: true,
        hasFormatStringRisk: false,
        api,
        status: 'unknown-source-length',
        destCapacity,
        sourceLength: null,
        detail: `sprintf format ${src} contains unbounded/dynamic specifier into "${dest}" (${destCapacity} bytes); manual bounds check required.`,
      };
    }
  }

  // Known source literal vs known destination capacity (strcpy/strcat/memcpy/etc.)
  if (api !== 'sprintf' && destCapacity !== null && srcLiteralLen !== null) {
    if (srcLiteralLen > destCapacity) {
      return {
        isCopyOp: true,
        hasFormatStringRisk: false,
        api,
        status: 'overflow',
        destCapacity,
        sourceLength: srcLiteralLen,
        detail: `${api} copies ~${srcLiteralLen} bytes into "${dest}" with capacity ${destCapacity} bytes.`,
      };
    }
    return {
      isCopyOp: true,
      hasFormatStringRisk: false,
      api,
      status: 'fits',
      destCapacity,
      sourceLength: srcLiteralLen,
      detail: `${api} copies ~${srcLiteralLen} bytes into "${dest}" with sufficient capacity ${destCapacity} bytes.`,
    };
  }

  // vsprintf into small known fixed buffer with dynamic vararg
  if (api === 'vsprintf' && destCapacity !== null && destCapacity <= 32) {
    return {
      isCopyOp: true,
      hasFormatStringRisk: false,
      api,
      status: 'overflow',
      destCapacity,
      sourceLength: null,
      detail: `${api} formats variable arguments into small fixed buffer "${dest}" (${destCapacity} bytes) without length bound.`,
    };
  }

  // Unknown pointer capacity or dynamic source length
  if (destCapacity === null) {
    return {
      isCopyOp: true,
      hasFormatStringRisk: false,
      api,
      status: 'unknown-capacity',
      destCapacity: null,
      sourceLength: srcLiteralLen,
      detail: `Destination "${dest}" has unknown buffer capacity; manual bounds verification required.`,
    };
  }

  return {
    isCopyOp: true,
    hasFormatStringRisk: false,
    api,
    status: 'unknown-source-length',
    destCapacity,
    sourceLength: null,
    detail: `${api} writes unknown-length source "${src}" into "${dest}" (${destCapacity} bytes).`,
  };
}
