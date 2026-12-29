/**
 * Copy and format-string operation analysis comparing source length
 * against destination buffer capacity.
 */

import { extractBufferCapacities, resolveLiteralLength } from './buffer-analysis.js';

const COPY_RE = /\b(strcpy|strcat|sprintf|vsprintf|strncpy|snprintf|memcpy|memmove)\s*\(([^;]*)\)/;
const FORMAT_STRING_DYNAMIC_RE = /\b(?:printf|fprintf|sprintf|snprintf|vsprintf|syslog)\s*\(\s*(?:[^,)]+,\s*)?([a-zA-Z_]\w*)\s*\)/;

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

  // Known source literal vs known destination capacity
  if (destCapacity !== null && srcLiteralLen !== null) {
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

  // Format expansion into small known fixed buffer with dynamic vararg
  if ((api === 'vsprintf' || api === 'sprintf') && destCapacity !== null && destCapacity <= 32) {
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
