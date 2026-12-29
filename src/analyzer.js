/**
 * Lightweight context analyzer, comment stripper, inline-ignore parser,
 * sanitizer detector, and multi-hop single-file taint tracker for
 * zero-dependency static analysis.
 */

import { tokenizeCode, supportsSyntaxAnalysis } from './syntax.js';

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
 * Parse inline suppression directives with optional governance metadata:
 *   sinkhound-ignore [RULE_ID, ...] [--reason "text"] [--expires YYYY-MM-DD]
 *   sinkhound-ignore-next-line [RULE_ID, ...] [--reason "text"] [--expires YYYY-MM-DD]
 * @param {string[]} lines
 * @param {string} [todayIso] YYYY-MM-DD override for testing expiration
 * @returns {Map<number, Map<string, { reason: string | null, expires: string | null, expired: boolean }>>}
 */
export function parseInlineIgnores(lines, todayIso = new Date().toISOString().slice(0, 10)) {
  const ignores = new Map();
  const directiveRe = /sinkhound-ignore(-next-line)?([^\r\n]*)/i;
  const reasonRe = /--reason\s+(?:"([^"]+)"|'([^']+)'|(\S+))/i;
  const expiresRe = /--expires\s+(\d{4}-\d{2}-\d{2})/i;

  function addIgnore(lineNum, ruleIds, meta) {
    if (!ignores.has(lineNum)) {
      ignores.set(lineNum, new Map());
    }
    const map = ignores.get(lineNum);
    if (ruleIds.length === 0) {
      map.set('*', meta);
      return;
    }
    for (const token of ruleIds) {
      map.set(token, meta);
    }
  }

  for (let i = 0; i < lines.length; i += 1) {
    const match = directiveRe.exec(lines[i]);
    if (!match) continue;
    const isNextLine = Boolean(match[1]);
    let rest = match[2] || '';

    const reasonMatch = reasonRe.exec(rest);
    const reason = reasonMatch ? (reasonMatch[1] || reasonMatch[2] || reasonMatch[3]) : null;
    if (reasonMatch) rest = rest.replace(reasonMatch[0], ' ');

    const expiresMatch = expiresRe.exec(rest);
    const expires = expiresMatch ? expiresMatch[1] : null;
    if (expiresMatch) rest = rest.replace(expiresMatch[0], ' ');

    const expired = Boolean(expires && expires < todayIso);
    const tokens = rest
      .split(/[\s,]+/)
      .map((t) => t.trim().toUpperCase())
      .filter((t) => /^[A-Z]{2,}-[A-Z0-9]+/.test(t));

    const lineNum = i + 1;
    addIgnore(isNextLine ? lineNum + 1 : lineNum, tokens, { reason, expires, expired });
  }

  return ignores;
}

/**
 * Look up suppression status for a rule on a given 1-indexed line.
 * @param {Map<number, Map<string, { reason: string | null, expires: string | null, expired: boolean }>>} inlineIgnores
 * @param {number} lineNum
 * @param {string} ruleId
 * @returns {{ matched: boolean, active: boolean, reason: string | null, expires: string | null, expired: boolean }}
 */
export function getSuppressionStatus(inlineIgnores, lineNum, ruleId) {
  const entryMap = inlineIgnores.get(lineNum);
  if (!entryMap) {
    return { matched: false, active: false, reason: null, expires: null, expired: false };
  }
  const meta = entryMap.get(ruleId) || entryMap.get('*');
  if (!meta) {
    return { matched: false, active: false, reason: null, expires: null, expired: false };
  }
  return {
    matched: true,
    active: !meta.expired,
    reason: meta.reason,
    expires: meta.expires,
    expired: meta.expired,
  };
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

const SANITIZERS_BY_LANG = {
  javascript: [
    { name: 'parseInt', re: /\bparseInt\s*\(/ },
    { name: 'parseFloat', re: /\bparseFloat\s*\(/ },
    { name: 'Number', re: /\bNumber\s*\(/ },
    { name: 'Boolean', re: /\bBoolean\s*\(/ },
    { name: 'encodeURIComponent', re: /\bencodeURIComponent\s*\(/ },
    { name: 'encodeURI', re: /\bencodeURI\s*\(/ },
    { name: 'DOMPurify.sanitize', re: /\bDOMPurify\.sanitize\s*\(/ },
    { name: 'sanitizeHtml', re: /\bsanitizeHtml\s*\(/ },
    { name: 'escapeHtml', re: /\bescapeHtml\s*\(/ },
    { name: 'validator.escape', re: /\bvalidator\.escape\s*\(/ },
    { name: 'path.basename', re: /\bpath\.basename\s*\(/ },
  ],
  typescript: [
    { name: 'parseInt', re: /\bparseInt\s*\(/ },
    { name: 'parseFloat', re: /\bparseFloat\s*\(/ },
    { name: 'Number', re: /\bNumber\s*\(/ },
    { name: 'Boolean', re: /\bBoolean\s*\(/ },
    { name: 'encodeURIComponent', re: /\bencodeURIComponent\s*\(/ },
    { name: 'encodeURI', re: /\bencodeURI\s*\(/ },
    { name: 'DOMPurify.sanitize', re: /\bDOMPurify\.sanitize\s*\(/ },
    { name: 'sanitizeHtml', re: /\bsanitizeHtml\s*\(/ },
    { name: 'escapeHtml', re: /\bescapeHtml\s*\(/ },
    { name: 'validator.escape', re: /\bvalidator\.escape\s*\(/ },
    { name: 'path.basename', re: /\bpath\.basename\s*\(/ },
  ],
  python: [
    { name: 'int', re: /\bint\s*\(/ },
    { name: 'float', re: /\bfloat\s*\(/ },
    { name: 'html.escape', re: /\bhtml\.escape\s*\(/ },
    { name: 'markupsafe.escape', re: /\b(?:markupsafe\.)?escape\s*\(/ },
    { name: 'shlex.quote', re: /\bshlex\.quote\s*\(/ },
    { name: 'urllib.parse.quote', re: /\burllib\.parse\.quote\s*\(/ },
    { name: 'os.path.basename', re: /\bos\.path\.basename\s*\(/ },
  ],
  php: [
    { name: 'intval', re: /\bintval\s*\(/ },
    { name: 'floatval', re: /\bfloatval\s*\(/ },
    { name: 'htmlspecialchars', re: /\bhtmlspecialchars\s*\(/ },
    { name: 'htmlentities', re: /\bhtmlentities\s*\(/ },
    { name: 'mysqli_real_escape_string', re: /\bmysqli_real_escape_string\s*\(/ },
    { name: 'escapeshellarg', re: /\bescapeshellarg\s*\(/ },
    { name: 'escapeshellcmd', re: /\bescapeshellcmd\s*\(/ },
    { name: 'basename', re: /\bbasename\s*\(/ },
    { name: 'filter_var', re: /\bfilter_var\s*\(/ },
  ],
  go: [
    { name: 'strconv.Atoi', re: /\bstrconv\.Atoi\s*\(/ },
    { name: 'strconv.ParseInt', re: /\bstrconv\.ParseInt\s*\(/ },
    { name: 'html.EscapeString', re: /\bhtml\.EscapeString\s*\(/ },
    { name: 'url.QueryEscape', re: /\burl\.QueryEscape\s*\(/ },
    { name: 'filepath.Base', re: /\bfilepath\.Base\s*\(/ },
  ],
  java: [
    { name: 'Integer.parseInt', re: /\bInteger\.parseInt\s*\(/ },
    { name: 'Long.parseLong', re: /\bLong\.parseLong\s*\(/ },
    { name: 'URLEncoder.encode', re: /\bURLEncoder\.encode\s*\(/ },
    { name: 'StringEscapeUtils.escapeHtml4', re: /\bStringEscapeUtils\.escapeHtml4\s*\(/ },
  ],
  ruby: [
    { name: 'to_i', re: /\.to_i\b/ },
    { name: 'to_f', re: /\.to_f\b/ },
    { name: 'ERB::Util.html_escape', re: /\bERB::Util\.html_escape\b/ },
    { name: 'CGI.escape', re: /\bCGI\.escape\b/ },
    { name: 'Shellwords.escape', re: /\bShellwords\.escape\b/ },
    { name: 'File.basename', re: /\bFile\.basename\b/ },
  ],
};

/**
 * Detect whether an expression invokes a known sanitizer for the language.
 * @param {string} expr
 * @param {string} language
 * @returns {string | null}
 */
export function detectSanitizer(expr, language) {
  const sanitizers = SANITIZERS_BY_LANG[language];
  if (!sanitizers || !expr) return null;
  for (const s of sanitizers) {
    if (s.re.test(expr)) return s.name;
  }
  return null;
}

/**
 * Check whether a path appears to be a test or spec file.
 * @param {string} filePath
 * @returns {boolean}
 */
export function isTestLikePath(filePath) {
  if (!filePath) return false;
  const normalized = filePath.replace(/\\/g, '/').toLowerCase();
  return (
    /(?:^|\/)(?:test|tests|__tests__|spec|specs)\//.test(normalized) ||
    /\.(?:test|spec)\.[a-z0-9]+$/.test(normalized)
  );
}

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
 * Assign a monotonically increasing scope ID for each PHP function/method body
 * so tainted local variables do not bleed across unrelated methods in a class.
 * @param {string[]} codeLines
 * @returns {number[]} 0-indexed array of scopeIds aligned with codeLines
 */
function computePhpScopeIds(codeLines) {
  const scopeIds = new Array(codeLines.length);
  const fnRe = /^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+[a-zA-Z_]\w*\s*\(/;
  let currentScope = 0;
  for (let i = 0; i < codeLines.length; i += 1) {
    if (fnRe.test(codeLines[i] ?? '')) {
      currentScope += 1;
    }
    scopeIds[i] = currentScope;
  }
  return scopeIds;
}

/**
 * Track untrusted variables assigned from HTTP/CLI inputs within a file.
 * Supports multi-hop propagation (default up to 5 hops), provenance chains,
 * language-aware sanitizer recognition, and per-method scoping for PHP.
 * @param {string[]} codeLines
 * @param {string} language
 * @param {object} [options]
 * @param {number} [options.maxHops=5]
 * @returns {Map<string, { line: number, source: string, sanitized: boolean, sanitizer: string | null, chain: string[], scopeId?: number }>}
 */
export function trackTaintedVariables(codeLines, language, { maxHops = 5 } = {}) {
  const sources = TAINT_SOURCES_BY_LANG[language];
  const tainted = new Map();
  if (!sources) return tainted;

  const isPhp = language === 'php';
  const scopeIds = isPhp ? computePhpScopeIds(codeLines) : null;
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
        assignments.push({ line: i + 1, names, rhs, scopeId: scopeIds ? scopeIds[i] : 0 });
      }
      break;
    }
  }

  function keyFor(name, scopeId) {
    return isPhp ? `${scopeId}:${name}` : name;
  }

  // Pass 1: direct taint sources
  for (const a of assignments) {
    for (const srcRe of sources) {
      const m = srcRe.exec(a.rhs);
      if (m) {
        const sanitizer = detectSanitizer(a.rhs, language);
        for (const name of a.names) {
          const k = keyFor(name, a.scopeId);
          if (!tainted.has(k)) {
            tainted.set(k, {
              name,
              line: a.line,
              source: m[0],
              sanitized: Boolean(sanitizer),
              sanitizer,
              chain: [m[0], name],
              scopeId: a.scopeId,
            });
          }
        }
        break;
      }
    }
  }

  // Pass 2..N: propagate taint across variable copies / transforms / sanitizers
  for (let hop = 0; hop < maxHops; hop += 1) {
    let added = false;
    for (const a of assignments) {
      const srcVar = findTaintedReference(a.rhs, tainted, isPhp ? a.scopeId : null);
      if (srcVar && a.line >= srcVar.line) {
        const rhsSanitizer = detectSanitizer(a.rhs, language);
        const sanitized = Boolean(srcVar.sanitized || rhsSanitizer);
        const sanitizer = rhsSanitizer || srcVar.sanitizer || null;
        for (const name of a.names) {
          const k = keyFor(name, a.scopeId);
          if (!tainted.has(k)) {
            tainted.set(k, {
              name,
              line: a.line,
              source: `${srcVar.name} (${srcVar.source})`,
              sanitized,
              sanitizer,
              chain: [...(srcVar.chain || [srcVar.source, srcVar.name]), name],
              scopeId: a.scopeId,
            });
            added = true;
          }
        }
      }
    }
    if (!added) break;
  }

  return tainted;
}

/**
 * Find the first tainted variable referenced in a line of code.
 * @param {string} line
 * @param {Map<string, { name?: string, line: number, source: string, sanitized?: boolean, sanitizer?: string | null, chain?: string[], scopeId?: number }>} taintedVars
 * @param {number | null} [scopeId=null] Optional PHP scope filter
 * @returns {{ name: string, line: number, source: string, sanitized: boolean, sanitizer: string | null, chain: string[] } | null}
 */
export function findTaintedReference(line, taintedVars, scopeId = null) {
  if (!taintedVars || taintedVars.size === 0) return null;
  for (const [key, info] of taintedVars.entries()) {
    if (scopeId !== null && info.scopeId !== undefined && info.scopeId !== scopeId) {
      continue;
    }
    const name = info.name || key;
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const prefix = name.startsWith('$') ? '' : '\\b';
    const re = new RegExp(`${prefix}${escaped}\\b`);
    if (re.test(line)) {
      return {
        name,
        line: info.line,
        source: info.source,
        sanitized: Boolean(info.sanitized),
        sanitizer: info.sanitizer || null,
        chain: info.chain || [info.source, name],
      };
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
  const scopeIds = language === 'php' ? computePhpScopeIds(codeLines) : null;
  const taintedVars = trackTaintedVariables(codeLines, language);
  const tokens = supportsSyntaxAnalysis(language) ? tokenizeCode(content, language) : [];

  return {
    rawLines,
    codeLines,
    inlineIgnores,
    scopeIds,
    taintedVars,
    tokens,
  };
}
