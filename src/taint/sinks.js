/**
 * Dangerous sink detection and parameterization checks for Sinkhound v2.0.
 */

export const SINK_PATTERNS = [
  { context: 'sql', re: /\b(?:query|execute|exec|raw|prepare)\s*\(/ },
  { context: 'command', re: /\b(?:child_process\.)?(?:exec|execSync|system|popen|shell_exec|passthru)\s*\(/ },
  { context: 'command', re: /\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True/ },
  { context: 'html', re: /\b(?:innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML|v-html|res\.send)\b/ },
  { context: 'js', re: /(?<![.\w$])(?:eval|Function)\s*\(|\bvm\.runIn(?:New|This)Context\s*\(/ },
  { context: 'filesystem', re: /\b(?:sendFile|readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|include|require_once)\s*\(/ },
  { context: 'deserialization', re: /\b(?:pickle\.loads|yaml\.load|unserialize|ObjectInputStream)\b/ },
  { context: 'memory', re: /\b(?:strcpy|strcat|sprintf|vsprintf|gets|memcpy|memmove|csf_vsprintf)\s*\(/ },
];

const PARAMETERIZED_SQL_PATTERNS = [
  // JS/TS: db.query("SELECT ... $1", [id]) or db.query("SELECT ... ?", [id])
  /\b(?:query|execute|all|get|run)\s*\(\s*['"][^'"]*(?:\$\d+|\?|:\w+)[^'"]*['"]\s*,\s*\[/,
  // Python: cursor.execute("SELECT ... %s", (id,)) or ("... ?", [id])
  /\bexecute\s*\(\s*['"][^'"]*(?:%s|\?|:\w+)[^'"]*['"]\s*,\s*(?:\(|\[)/,
  // Prepared statement binding
  /\bprepare\s*\([^)]*\)\s*\.(?:bind|execute|run|all|get)\s*\(/,
];

/**
 * Detect sink context(s) present on a line of code.
 * @param {string} line
 * @returns {Array<{ context: string, match: string }>}
 */
export function detectSinks(line) {
  if (!line) return [];
  const hits = [];
  for (const s of SINK_PATTERNS) {
    const m = s.re.exec(line);
    if (m) {
      hits.push({ context: s.context, match: m[0] });
    }
  }
  return hits;
}

/**
 * Infer sink context from a finding's rule metadata or matched snippet.
 * @param {object} finding
 * @returns {string}
 */
export function inferSinkContext(finding) {
  if (!finding) return 'generic';
  const id = String(finding.ruleId || '');
  const title = String(finding.title || '').toLowerCase();
  const cat = String(finding.category || '').toLowerCase();

  if (title.includes('sql') || id === 'INJ-001' || id === 'INJ-002' || id === 'PY-002') return 'sql';
  if (title.includes('command') || id === 'INJ-003' || id === 'INJ-004' || id === 'PY-001' || id === 'PHP-001') return 'command';
  if (title.includes('xss') || title.includes('html') || id === 'INJ-008' || id === 'INJ-009' || id === 'INJ-010' || id === 'INJ-011' || id === 'INJ-015' || id === 'PHP-003') return 'html';
  if (title.includes('eval') || title.includes('function') || id === 'INJ-005' || id === 'INJ-006' || id === 'INJ-016') return 'js';
  if (cat === 'filesystem' || id === 'PHP-002') return 'filesystem';
  if (cat === 'deserialization' || id === 'SUP-001' || id === 'SUP-002' || id === 'SUP-003') return 'deserialization';
  if (cat === 'memory' || /vsprintf|sprintf|strcpy|strcat|memcpy|gets/.test(title)) return 'memory';
  return cat || 'generic';
}

/**
 * Return true if the line executes a parameterized SQL query with bound parameters.
 * @param {string} line
 * @returns {boolean}
 */
export function isParameterizedSqlQuery(line) {
  if (!line) return false;
  return PARAMETERIZED_SQL_PATTERNS.some((re) => re.test(line));
}
