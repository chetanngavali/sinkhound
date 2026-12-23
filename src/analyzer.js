/**
 * Lightweight context analyzer, comment stripper, inline-ignore parser,
 * and single-file taint tracker for zero-dependency static analysis.
 */

const SLASH_COMMENT_LANGS = new Set([
  'javascript', 'typescript', 'go', 'java', 'c', 'cpp', 'csharp', 'rust', 'php', 'css', 'terraform',
]);

const HASH_COMMENT_LANGS = new Set([
  'python', 'ruby', 'shell', 'yaml', 'toml', 'dockerfile', 'env', 'config', 'php', 'terraform',
]);

const SQL_COMMENT_LANGS = new Set(['sql']);
const HTML_COMMENT_LANGS = new Set(['html', 'xml', 'javascript']);

/**
 * Strip comments while preserving exact line count and string contents.
 * @param {string} content
 * @param {string} language
 * @returns {string[]}
 */
export function stripCommentsPreservingLines(content, language) {
  const slashComments = SLASH_COMMENT_LANGS.has(language);
  const hashComments = HASH_COMMENT_LANGS.has(language);
  const sqlComments = SQL_COMMENT_LANGS.has(language);
  const htmlComments = HTML_COMMENT_LANGS.has(language);

  if (!slashComments && !hashComments && !sqlComments && !htmlComments) {
    return content.split(/\r?\n/);
  }

  const out = [];
  const len = content.length;
  let i = 0;
  let quote = null;
  let inBlockComment = false;
  let inHtmlComment = false;

  while (i < len) {
    const ch = content[i];
    const next = content[i + 1];

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        out.push('  ');
        i += 2;
      } else if (ch === '\n') {
        out.push('\n');
        i += 1;
      } else {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    if (inHtmlComment) {
      if (ch === '-' && next === '-' && content[i + 2] === '>') {
        inHtmlComment = false;
        out.push('   ');
        i += 3;
      } else if (ch === '\n') {
        out.push('\n');
        i += 1;
      } else {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    if (quote) {
      out.push(ch);
      if (ch === '\\' && i + 1 < len) {
        out.push(content[i + 1]);
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      i += 1;
      continue;
    }

    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      out.push(ch);
      i += 1;
      continue;
    }

    if (slashComments && ch === '/' && next === '/') {
      while (i < len && content[i] !== '\n') {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    if (slashComments && ch === '/' && next === '*') {
      inBlockComment = true;
      out.push('  ');
      i += 2;
      continue;
    }

    if (hashComments && ch === '#') {
      // Preserve shebang on line 1
      if (i === 0 && next === '!') {
        while (i < len && content[i] !== '\n') {
          out.push(content[i]);
          i += 1;
        }
        continue;
      }
      while (i < len && content[i] !== '\n') {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    if (sqlComments && ch === '-' && next === '-') {
      while (i < len && content[i] !== '\n') {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    if (htmlComments && ch === '<' && next === '!' && content[i + 2] === '-' && content[i + 3] === '-') {
      inHtmlComment = true;
      out.push('    ');
      i += 4;
      continue;
    }

    out.push(ch);
    i += 1;
  }

  return out.join('').split(/\r?\n/);
}

/**
 * Parse inline suppression directives:
 *   sinkhound-ignore [RULE_ID, ...]
 *   sinkhound-ignore-next-line [RULE_ID, ...]
 * @param {string[]} lines
 * @returns {Map<number, Set<string>>} 1-indexed line number -> ignored rule IDs ('*' means all)
 */
export function parseInlineIgnores(lines) {
  const ignores = new Map();
  const directiveRe = /sinkhound-ignore(-next-line)?(?:\s+([A-Z0-9_,\-\s]+))?/i;

  function addIgnore(lineNum, ruleList) {
    if (!ignores.has(lineNum)) {
      ignores.set(lineNum, new Set());
    }
    const set = ignores.get(lineNum);
    if (!ruleList) {
      set.add('*');
      return;
    }
    const tokens = ruleList
      .split(/[\s,]+/)
      .map((t) => t.trim().toUpperCase())
      .filter((t) => /^[A-Z]{2,}-[A-Z0-9]+/.test(t));
    if (tokens.length === 0) {
      set.add('*');
    } else {
      for (const token of tokens) {
        set.add(token);
      }
    }
  }

  for (let i = 0; i < lines.length; i += 1) {
    const match = directiveRe.exec(lines[i]);
    if (!match) continue;
    const isNextLine = Boolean(match[1]);
    const ruleIds = match[2] || '';
    const lineNum = i + 1;
    addIgnore(isNextLine ? lineNum + 1 : lineNum, ruleIds);
  }

  return ignores;
}

const TAINT_SOURCES_BY_LANG = {
  javascript: [
    /\breq\.(?:body|query|params|headers|cookies|originalUrl|url|path|files)\b/,
    /\brequest\.(?:body|query|params|headers|cookies|url)\b/,
    /\bctx\.(?:request\.body|query|params|headers)\b/,
    /\bevent\.(?:body|queryStringParameters|pathParameters|headers)\b/,
    /\bwindow\.location(?:\.(?:href|search|hash|pathname))?\b/,
    /\bdocument\.(?:location|URL|referrer|cookie)\b/,
    /\bnew\s+URLSearchParams\b/,
    /\bprocess\.argv\b/,
  ],
  typescript: [
    /\breq\.(?:body|query|params|headers|cookies|originalUrl|url|path|files)\b/,
    /\brequest\.(?:body|query|params|headers|cookies|url)\b/,
    /\bctx\.(?:request\.body|query|params|headers)\b/,
    /\bevent\.(?:body|queryStringParameters|pathParameters|headers)\b/,
    /\bwindow\.location(?:\.(?:href|search|hash|pathname))?\b/,
    /\bdocument\.(?:location|URL|referrer|cookie)\b/,
    /\bnew\s+URLSearchParams\b/,
    /\bprocess\.argv\b/,
  ],
  python: [
    /\brequest\.(?:args|form|values|json|data|headers|cookies|files|GET|POST|body)\b/,
    /\bsys\.argv\b/,
    /\binput\s*\(/,
  ],
  php: [
    /\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b/,
    /file_get_contents\s*\(\s*['"]php:\/\/input['"]\s*\)/,
  ],
  go: [
    /\br\.(?:URL\.Query|FormValue|PostFormValue|Header\.Get|Cookie)\b/,
    /\bc\.(?:Query|Param|PostForm|GetHeader|BindJSON)\b/,
    /\bos\.Args\b/,
  ],
  java: [
    /\brequest\.get(?:Parameter|Header|QueryString|Cookies|InputStream|Reader)\b/,
    /@RequestParam\b|@PathVariable\b|@RequestBody\b/,
  ],
  ruby: [
    /\bparams\[/,
    /\brequest\.(?:params|headers|cookies|body)\b/,
    /\bARGV\b/,
  ],
};

const ASSIGNMENT_PATTERNS = [
  /^\s*(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*(.+)/,
  /^\s*(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*(.+)/,
  /^\s*(\$[a-zA-Z_]\w*)\s*=\s*(.+)/,
  /^\s*([a-zA-Z_]\w*)\s*:?=\s*(.+)/,
];

/**
 * Check if a line is itself directly referencing a known untrusted source.
 * @param {string} line
 * @param {string} language
 * @returns {boolean}
 */
export function hasDirectTaintSource(line, language) {
  const sources = TAINT_SOURCES_BY_LANG[language];
  if (!sources) return false;
  return sources.some((re) => re.test(line));
}

/**
 * Track untrusted variables assigned from HTTP/CLI inputs within a file.
 * Supports 2-hop propagation (e.g., `const a = req.query.id; const b = a.trim();`).
 * @param {string[]} codeLines
 * @param {string} language
 * @returns {Map<string, { line: number, source: string }>}
 */
export function trackTaintedVariables(codeLines, language) {
  const sources = TAINT_SOURCES_BY_LANG[language];
  const tainted = new Map();
  if (!sources) return tainted;

  const assignments = [];

  for (let i = 0; i < codeLines.length; i += 1) {
    const line = codeLines[i];
    for (const pattern of ASSIGNMENT_PATTERNS) {
      const m = pattern.exec(line);
      if (!m) continue;
      const lhs = m[1];
      const rhs = m[2];
      // Support destructuring: const { id, name: userName } = req.query
      const names = lhs
        .split(',')
        .map((part) => {
          const alias = part.split(':').pop().split('=')[0].trim();
          return alias;
        })
        .filter((name) => /^[$a-zA-Z_][\w$]*$/.test(name) && name.length >= 2);

      if (names.length > 0) {
        assignments.push({ line: i + 1, names, rhs });
      }
      break;
    }
  }

  // Pass 1: direct taint sources
  for (const a of assignments) {
    for (const srcRe of sources) {
      const m = srcRe.exec(a.rhs);
      if (m) {
        for (const name of a.names) {
          if (!tainted.has(name)) {
            tainted.set(name, { line: a.line, source: m[0] });
          }
        }
        break;
      }
    }
  }

  // Pass 2 & 3: propagate taint across variable copies / string transforms
  for (let hop = 0; hop < 2; hop += 1) {
    for (const a of assignments) {
      const srcVar = findTaintedReference(a.rhs, tainted);
      if (srcVar && a.line >= srcVar.line) {
        for (const name of a.names) {
          if (!tainted.has(name)) {
            tainted.set(name, { line: a.line, source: `${srcVar.name} (${srcVar.source})` });
          }
        }
      }
    }
  }

  return tainted;
}

/**
 * Find the first tainted variable referenced in a line of code.
 * @param {string} line
 * @param {Map<string, { line: number, source: string }>} taintedVars
 * @returns {{ name: string, line: number, source: string } | null}
 */
export function findTaintedReference(line, taintedVars) {
  if (!taintedVars || taintedVars.size === 0) return null;
  for (const [name, info] of taintedVars.entries()) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const prefix = name.startsWith('$') ? '' : '\\b';
    const re = new RegExp(`${prefix}${escaped}\\b`);
    if (re.test(line)) {
      return { name, ...info };
    }
  }
  return null;
}

/**
 * Build full analysis context for a source file.
 * @param {string} content
 * @param {string} language
 */
export function analyzeFileContext(content, language) {
  const rawLines = content.split(/\r?\n/);
  const codeLines = stripCommentsPreservingLines(content, language);
  const inlineIgnores = parseInlineIgnores(rawLines);
  const taintedVars = trackTaintedVariables(codeLines, language);

  return {
    rawLines,
    codeLines,
    inlineIgnores,
    taintedVars,
  };
}
