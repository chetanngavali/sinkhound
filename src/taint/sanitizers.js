/**
 * Context-sensitive sanitizer validation for Sinkhound v2.0.
 *
 * CRITICAL SAFEGUARD: Never trusts a function simply because its name contains
 * `sanitize`, `escape`, or `validate`. Only verified built-in sanitizers that
 * actually protect the target sink context are classified as `effective`.
 */

const VERIFIED_SANITIZERS = [
  { name: 'parseInt', re: /\bparseInt\s*\(/, protects: ['sql', 'command', 'html', 'filesystem', 'url'] },
  { name: 'parseFloat', re: /\bparseFloat\s*\(/, protects: ['sql', 'command', 'html', 'filesystem', 'url'] },
  { name: 'Number', re: /\bNumber\s*\(/, protects: ['sql', 'command', 'html', 'filesystem', 'url'] },
  { name: 'Boolean', re: /\bBoolean\s*\(/, protects: ['sql', 'command', 'html'] },
  { name: 'int', re: /\bint\s*\(/, protects: ['sql', 'command', 'html', 'filesystem'] },
  { name: 'float', re: /\bfloat\s*\(/, protects: ['sql', 'command', 'html', 'filesystem'] },
  { name: 'intval', re: /\bintval\s*\(/, protects: ['sql', 'command', 'html', 'filesystem'] },
  { name: 'floatval', re: /\bfloatval\s*\(/, protects: ['sql', 'command', 'html', 'filesystem'] },
  { name: 'strconv.Atoi', re: /\bstrconv\.Atoi\s*\(/, protects: ['sql', 'command', 'html', 'filesystem'] },
  { name: 'strconv.ParseInt', re: /\bstrconv\.ParseInt\s*\(/, protects: ['sql', 'command', 'html', 'filesystem'] },
  { name: 'Integer.parseInt', re: /\bInteger\.parseInt\s*\(/, protects: ['sql', 'command', 'html', 'filesystem'] },
  { name: 'Long.parseLong', re: /\bLong\.parseLong\s*\(/, protects: ['sql', 'command', 'html', 'filesystem'] },
  { name: 'to_i', re: /\.to_i\b/, protects: ['sql', 'command', 'html', 'filesystem'] },
  { name: 'to_f', re: /\.to_f\b/, protects: ['sql', 'command', 'html', 'filesystem'] },

  // SQL escaping
  { name: 'mysqli_real_escape_string', re: /\bmysqli_real_escape_string\s*\(/, protects: ['sql'] },

  // Command escaping
  { name: 'shlex.quote', re: /\bshlex\.quote\s*\(/, protects: ['command'] },
  { name: 'escapeshellarg', re: /\bescapeshellarg\s*\(/, protects: ['command'] },
  { name: 'escapeshellcmd', re: /\bescapeshellcmd\s*\(/, protects: ['command'] },
  { name: 'Shellwords.escape', re: /\bShellwords\.escape\s*\(/, protects: ['command'] },

  // HTML / XSS escaping
  { name: 'DOMPurify.sanitize', re: /\bDOMPurify\.sanitize\s*\(/, protects: ['html'] },
  { name: 'escapeHtml', re: /\bescapeHtml\s*\(/, protects: ['html'] },
  { name: 'validator.escape', re: /\bvalidator\.escape\s*\(/, protects: ['html'] },
  { name: 'html.escape', re: /\bhtml\.escape\s*\(/, protects: ['html'] },
  { name: 'markupsafe.escape', re: /\b(?:markupsafe\.)?escape\s*\(/, protects: ['html'] },
  { name: 'htmlspecialchars', re: /\bhtmlspecialchars\s*\(/, protects: ['html'] },
  { name: 'htmlentities', re: /\bhtmlentities\s*\(/, protects: ['html'] },
  { name: 'html.EscapeString', re: /\bhtml\.EscapeString\s*\(/, protects: ['html'] },
  { name: 'ERB::Util.html_escape', re: /\bERB::Util\.html_escape\b/, protects: ['html'] },
  { name: 'StringEscapeUtils.escapeHtml4', re: /\bStringEscapeUtils\.escapeHtml4\s*\(/, protects: ['html'] },

  // URL encoding
  { name: 'encodeURIComponent', re: /\bencodeURIComponent\s*\(/, protects: ['url', 'html'] },
  { name: 'encodeURI', re: /\bencodeURI\s*\(/, protects: ['url'] },
  { name: 'urllib.parse.quote', re: /\burllib\.parse\.quote\s*\(/, protects: ['url'] },
  { name: 'url.QueryEscape', re: /\burl\.QueryEscape\s*\(/, protects: ['url'] },
  { name: 'URLEncoder.encode', re: /\bURLEncoder\.encode\s*\(/, protects: ['url'] },
  { name: 'CGI.escape', re: /\bCGI\.escape\b/, protects: ['url'] },

  // Path traversal protection
  { name: 'path.basename', re: /\bpath\.basename\s*\(/, protects: ['filesystem'] },
  { name: 'os.path.basename', re: /\bos\.path\.basename\s*\(/, protects: ['filesystem'] },
  { name: 'basename', re: /\bbasename\s*\(/, protects: ['filesystem'] },
  { name: 'filepath.Base', re: /\bfilepath\.Base\s*\(/, protects: ['filesystem'] },
  { name: 'File.basename', re: /\bFile\.basename\b/, protects: ['filesystem'] },
];

const NAME_ONLY_HEURISTIC_RE = /\b([a-zA-Z0-9_$]*(?:sanitize|escape|validate|clean|filter)[a-zA-Z0-9_$]*)\s*\(/i;

/**
 * Validate whether an expression contains a sanitizer that actually protects `sinkContext`.
 *
 * Returns:
 * - `{ status: 'effective', name, protects, detail }`
 * - `{ status: 'wrong-context', name, protects, detail }`
 * - `{ status: 'unverified-name-only', name, protects: [], detail }`
 * - `{ status: 'none', name: null, protects: [], detail }`
 *
 * @param {string} expr
 * @param {string} sinkContext
 */
export function validateSanitizer(expr, sinkContext = 'generic') {
  if (!expr) {
    return { status: 'none', name: null, protects: [], detail: 'No sanitizer identified.' };
  }

  for (const s of VERIFIED_SANITIZERS) {
    if (!s.re.test(expr)) continue;
    if (sinkContext === 'generic' || s.protects.includes(sinkContext)) {
      return {
        status: 'effective',
        name: s.name,
        protects: s.protects,
        detail: `Verified sanitizer "${s.name}" protects ${sinkContext} context.`,
      };
    }
    return {
      status: 'wrong-context',
      name: s.name,
      protects: s.protects,
      detail: `Sanitizer "${s.name}" protects [${s.protects.join(', ')}], NOT "${sinkContext}".`,
    };
  }

  // Flag suspiciously named custom functions WITHOUT trusting them as effective
  const m = NAME_ONLY_HEURISTIC_RE.exec(expr);
  if (m) {
    return {
      status: 'unverified-name-only',
      name: m[1],
      protects: [],
      detail: `Function "${m[1]}()" matches a sanitizer naming heuristic only; implementation is not verified for "${sinkContext}".`,
    };
  }

  return { status: 'none', name: null, protects: [], detail: 'No sanitizer identified.' };
}
