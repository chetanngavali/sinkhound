/**
 * Zero-dependency lexer/tokenizer and lightweight call-site inspector for
 * JavaScript and TypeScript source files.
 *
 * Distinguishes actual executable code from comments, string literals,
 * and non-interpolated template literal text (while keeping `${...}`
 * template expressions classified as code).
 */

const TOKENIZABLE_LANGS = new Set(['javascript', 'typescript']);

/**
 * Determine whether the tokenizer supports the given language.
 * @param {string} language
 * @returns {boolean}
 */
export function supportsSyntaxAnalysis(language) {
  return TOKENIZABLE_LANGS.has(language);
}

/**
 * Tokenize JS/TS source into contiguous non-overlapping spans of type:
 * 'code' | 'string' | 'template' | 'comment'.
 * @param {string} content
 * @param {string} language
 * @returns {Array<{ type: 'code'|'string'|'template'|'comment', start: number, end: number }>}
 */
export function tokenizeCode(content, language) {
  if (!supportsSyntaxAnalysis(language) || !content) {
    return [];
  }

  const tokens = [];
  const len = content.length;
  let i = 0;
  let codeStart = 0;

  // Stack of brace depths for nested `${ ... }` expressions inside template literals
  const templateBraceStack = [];

  function flushCode(end) {
    if (end > codeStart) {
      tokens.push({ type: 'code', start: codeStart, end });
    }
  }

  function scanTemplateLiteralText(startPos) {
    let pos = startPos;
    while (pos < len) {
      const ch = content[pos];
      if (ch === '\\') {
        pos += 2;
        continue;
      }
      if (ch === '`') {
        tokens.push({ type: 'template', start: startPos, end: pos + 1 });
        return pos + 1;
      }
      if (ch === '$' && content[pos + 1] === '{') {
        tokens.push({ type: 'template', start: startPos, end: pos + 2 });
        templateBraceStack.push(0);
        return pos + 2;
      }
      pos += 1;
    }
    tokens.push({ type: 'template', start: startPos, end: len });
    return len;
  }

  while (i < len) {
    const ch = content[i];
    const next = content[i + 1];

    // Line comment
    if (ch === '/' && next === '/') {
      flushCode(i);
      const start = i;
      i += 2;
      while (i < len && content[i] !== '\n') i += 1;
      tokens.push({ type: 'comment', start, end: i });
      codeStart = i;
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      flushCode(i);
      const start = i;
      i += 2;
      while (i < len && !(content[i] === '*' && content[i + 1] === '/')) i += 1;
      i = i < len ? i + 2 : len;
      tokens.push({ type: 'comment', start, end: i });
      codeStart = i;
      continue;
    }

    // Single or double quoted string
    if (ch === '"' || ch === "'") {
      flushCode(i);
      const quote = ch;
      const start = i;
      i += 1;
      while (i < len) {
        if (content[i] === '\\') {
          i += 2;
          continue;
        }
        if (content[i] === quote || content[i] === '\n') {
          if (content[i] === quote) i += 1;
          break;
        }
        i += 1;
      }
      tokens.push({ type: 'string', start, end: i });
      codeStart = i;
      continue;
    }

    // Template literal
    if (ch === '`') {
      flushCode(i);
      tokens.push({ type: 'template', start: i, end: i + 1 });
      i = scanTemplateLiteralText(i + 1);
      codeStart = i;
      continue;
    }

    // Track braces when inside a template `${ ... }` expression
    if (templateBraceStack.length > 0) {
      if (ch === '{') {
        templateBraceStack[templateBraceStack.length - 1] += 1;
      } else if (ch === '}') {
        const depth = templateBraceStack[templateBraceStack.length - 1];
        if (depth === 0) {
          templateBraceStack.pop();
          flushCode(i);
          tokens.push({ type: 'template', start: i, end: i + 1 });
          i = scanTemplateLiteralText(i + 1);
          codeStart = i;
          continue;
        }
        templateBraceStack[templateBraceStack.length - 1] -= 1;
      }
    }

    i += 1;
  }

  flushCode(len);
  return tokens;
}

/**
 * Find the token type covering a given character offset using binary search.
 * @param {Array<{ type: string, start: number, end: number }>} tokens
 * @param {number} offset
 * @returns {'code'|'string'|'template'|'comment'|null}
 */
export function getTokenTypeAtOffset(tokens, offset) {
  if (!tokens || tokens.length === 0) return null;
  let lo = 0;
  let hi = tokens.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const tok = tokens[mid];
    if (offset < tok.start) {
      hi = mid - 1;
    } else if (offset >= tok.end) {
      lo = mid + 1;
    } else {
      return tok.type;
    }
  }
  return null;
}

/**
 * Return true if the character offset lies inside a string or template text literal.
 * @param {Array<{ type: string, start: number, end: number }>} tokens
 * @param {number} offset
 * @returns {boolean}
 */
export function isInsideStringLiteral(tokens, offset) {
  const type = getTokenTypeAtOffset(tokens, offset);
  return type === 'string' || type === 'template';
}

/**
 * Return true if the character offset lies inside a string/template literal
 * on the given 1-indexed line and column using a prebuilt line offset table.
 * @param {Array<{ type: string, start: number, end: number }>} tokens
 * @param {number[]} lineOffsets
 * @param {number} line
 * @param {number} column
 * @returns {boolean}
 */
export function isPositionInString(tokens, lineOffsets, line, column) {
  if (!tokens || tokens.length === 0 || !lineOffsets || line < 1 || line > lineOffsets.length) {
    return false;
  }
  const offset = lineOffsets[line - 1] + Math.max(0, column - 1);
  return isInsideStringLiteral(tokens, offset);
}
