/**
 * Untrusted input source detection for Sinkhound v2.0 taint verification.
 */

export const SOURCE_PATTERNS = [
  // HTTP request parameters, headers, cookies, body
  { kind: 'http-request', re: /\breq\.(?:body|query|params|headers|cookies|originalUrl|url|path|files)\b/ },
  { kind: 'http-request', re: /\brequest\.(?:body|query|params|headers|cookies|url|args|form|values|json|data|files|GET|POST)\b/ },
  { kind: 'http-request', re: /\bctx\.(?:request\.body|query|params|headers)\b/ },
  { kind: 'http-request', re: /\bevent\.(?:body|queryStringParameters|pathParameters|headers)\b/ },
  { kind: 'http-request', re: /\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b/ },
  { kind: 'http-request', re: /\br\.(?:URL\.Query|FormValue|PostFormValue|Header\.Get|Cookie)\b/ },
  { kind: 'http-request', re: /\bc\.(?:Query|Param|PostForm|GetHeader|BindJSON)\b/ },
  { kind: 'http-request', re: /\brequest\.get(?:Parameter|Header|QueryString|Cookies|InputStream|Reader)\b/ },
  { kind: 'http-request', re: /\bparams\[/ },

  // URL & query parameters
  { kind: 'url-query', re: /\bwindow\.location(?:\.(?:href|search|hash|pathname))?\b/ },
  { kind: 'url-query', re: /\bdocument\.(?:location|URL|referrer|cookie)\b/ },
  { kind: 'url-query', re: /\bnew\s+URLSearchParams\b/ },

  // File & environment inputs
  { kind: 'file-env', re: /\bprocess\.env\b/ },
  { kind: 'file-env', re: /\bos\.(?:environ|getenv)\b/ },
  { kind: 'file-env', re: /\bgetenv\s*\(/ },
  { kind: 'file-env', re: /\b(?:fs\.)?readFile(?:Sync)?\s*\(/ },
  { kind: 'file-env', re: /file_get_contents\s*\(/ },

  // IPC messages
  { kind: 'ipc', re: /\bipc(?:Renderer|Main)\.(?:on|handle|once)\b/ },
  { kind: 'ipc', re: /\bevent\.data\b/ },

  // User-controlled JSON
  { kind: 'json-input', re: /\bJSON\.parse\s*\(/ },
  { kind: 'json-input', re: /\bjson\.loads\s*\(/ },
  { kind: 'json-input', re: /\bjson_decode\s*\(/ },

  // Network socket input
  { kind: 'network-socket', re: /\bsocket\.on\s*\(\s*['"]data['"]/ },
  { kind: 'network-socket', re: /\b(?:conn|sock|socket)\.recv\s*\(/ },
  { kind: 'network-socket', re: /\brecv(?:from|msg)?\s*\(/ },

  // CLI arguments / stdin
  { kind: 'cli', re: /\b(?:process\.argv|sys\.argv|os\.Args|ARGV)\b/ },
  { kind: 'cli', re: /\binput\s*\(/ },
];

/**
 * Identify untrusted input sources present in a line of code.
 * @param {string} line
 * @returns {Array<{ kind: string, match: string }>}
 */
export function detectSources(line) {
  if (!line) return [];
  const hits = [];
  for (const src of SOURCE_PATTERNS) {
    const m = src.re.exec(line);
    if (m) {
      hits.push({ kind: src.kind, match: m[0] });
    }
  }
  return hits;
}

/**
 * Return true if the line references any recognized untrusted input source.
 * @param {string} line
 * @returns {boolean}
 */
export function hasAnySource(line) {
  return detectSources(line).length > 0;
}
