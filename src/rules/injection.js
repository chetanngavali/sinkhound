/**
 * Injection vulnerability rules (SQLi, NoSQLi, Command, Code, XSS, SSTI).
 */
export const injectionRules = [
  {
    id: 'INJ-001',
    title: 'SQL Injection via Template Literal',
    category: 'injection',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /\b(?:query|execute|exec|raw|all|get|run|prepare)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|WHERE)[^`]*\$\{[^}]+\}/gi,
    taintBoost: true,
    message: 'SQL query constructed with template literal interpolation.',
    remediation: 'Use parameterized queries or prepared statements with bound parameters instead of interpolating variables into SQL strings.',
    example: {
      bad: 'db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);',
      good: 'db.query("SELECT * FROM users WHERE id = $1", [req.query.id]);',
    },
  },
  {
    id: 'INJ-002',
    title: 'SQL Injection via String Concatenation',
    category: 'injection',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript', 'java', 'csharp', 'php', 'go', 'ruby'],
    pattern: /(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\r\n;]{0,120}"\s*(?:\+|\.)\s*(?!['"\s])[a-zA-Z_$][\w$.[\]()]*\b|(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\r\n;]{0,120}'\s*(?:\+|\.)\s*(?!['"\s])[a-zA-Z_$][\w$.[\]()]*\b/gi,
    validate: (match, ctx) => {
      const line = ctx.codeLineText || ctx.lineText || '';
      // Skip non-SQL sinks: loggers, DOM URLs, textContent, HTML form actions, backup file writes
      if (/\b(?:error_log|console\.(?:log|error|warn|info)|logError|logger\.\w+|fwrite|textContent|innerText|form\.action)\b/i.test(line)) {
        return false;
      }
      if (/<form\b|\bfetch\s*\(/i.test(line)) {
        return false;
      }
      // Skip parameterized PHP clause builders using implode() with bound $params/$bindData
      if (ctx.language === 'php' && /\bimplode\s*\(/.test(line)) {
        const nextLines = Array.isArray(ctx.codeLines)
          ? ctx.codeLines.slice(Math.max(0, ctx.line - 1), Math.min(ctx.codeLines.length, ctx.line + 3)).join('\n')
          : line;
        if (/Database::(?:query|fetch|fetchAll)\s*\([^;]*\$(?:params|bindData|bind)\b|\$stmt->execute\s*\(/.test(nextLines) ||
            /WHERE\s+.*:\w+/i.test(nextLines) ||
            /,\s*\$(?:params|bindData|bind)\b/.test(nextLines)) {
          return false;
        }
      }
      // Require actual SQL clause syntax instead of bare English words like "update"/"delete"
      return /\b(?:SELECT\s+.+?\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[\w`"']+\s+SET\b|DELETE\s+FROM\b)/i.test(line);
    },
    taintBoost: true,
    message: 'SQL statement appears to be assembled with dynamic string concatenation.',
    remediation: 'Use parameterized queries / prepared statements (e.g., `?` or `$1` placeholders) to separate SQL structure from data.',
    example: {
      bad: 'const sql = "SELECT * FROM users WHERE name = \'" + userName + "\'";',
      good: 'const sql = "SELECT * FROM users WHERE name = ?"; db.query(sql, [userName]);',
    },
  },
  {
    id: 'INJ-003',
    title: 'OS Command Injection (exec / execSync)',
    category: 'injection',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /\b(?:child_process\.)?(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|\w+(?:\s*\+)?)/g,
    validate: (match, ctx) => {
      // Skip pure hardcoded literal strings like execSync('git rev-parse HEAD')
      const raw = match[0];
      if (/exec(?:Sync)?\s*\(\s*['"][^'"]*['"]\s*$/.test(raw)) return false;
      // Only check lines with dynamic interpolation, concatenation, or non-literal arg
      const afterParen = raw.slice(raw.indexOf('(') + 1).trim();
      if (/^['"][^'"]*['"]$/.test(afterParen)) return false;
      if (ctx.lineText && /\bexec(?:Sync)?\s*\(\s*['"][^'"]+['"]\s*(?:,|\))/.test(ctx.lineText)) {
        return false;
      }
      if (ctx.lineText && /\bnew\s+RegExp\b|\.exec\s*\(/.test(ctx.lineText) && !/child_process|execSync/.test(ctx.lineText)) {
        // Disambiguate RegExp.prototype.exec(str) from child_process.exec(cmd)
        if (/\b(?:re|regex|pattern|directiveRe|match|srcRe|RegExp)\w*\.exec\s*\(/i.test(ctx.lineText)) return false;
        if (/[a-zA-Z0-9_$]+\.exec\s*\(/.test(ctx.lineText) && !/\bchild_process\.exec\s*\(/.test(ctx.lineText) && !/\bcp\.exec\s*\(/.test(ctx.lineText)) {
          return false;
        }
      }
      return true;
    },
    taintBoost: true,
    message: 'Dynamic command passed to shell-executing exec()/execSync().',
    remediation: 'Use execFile() or spawn() with an explicit argument array and `shell: false`, and validate any user-supplied values against an allowlist.',
    example: {
      bad: 'exec(`ping -c 1 ${req.query.host}`);',
      good: 'execFile("ping", ["-c", "1", validatedHost], { shell: false });',
    },
  },
  {
    id: 'INJ-004',
    title: 'Shell Enabled in spawn / execFile',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*shell\s*:\s*true/g,
    taintBoost: true,
    message: 'Process spawned with `shell: true`, re-introducing command injection risk.',
    remediation: 'Set `shell: false` (the default) and pass arguments separately as an array.',
    example: {
      bad: 'spawn("ls", [userDir], { shell: true });',
      good: 'spawn("ls", [userDir], { shell: false });',
    },
  },
  {
    id: 'INJ-005',
    title: 'Dynamic Code Execution via eval()',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-95',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript', 'python', 'php', 'ruby'],
    pattern: /(?<![.\w$])eval\s*\(/g,
    taintBoost: true,
    message: 'Use of eval() executes arbitrary code and creates severe injection risks.',
    remediation: 'Avoid eval(). Use JSON.parse() for data, safe expression parsers, or explicit switch/map dispatch for dynamic behavior.',
    example: {
      bad: 'const result = eval(req.body.formula);',
      good: 'const result = JSON.parse(req.body.data);',
    },
  },
  {
    id: 'INJ-006',
    title: 'Dynamic Code Execution via Function Constructor',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-95',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /\bnew\s+Function\s*\(/g,
    taintBoost: true,
    message: 'new Function() compiles and executes code from strings similarly to eval().',
    remediation: 'Refactor to use static functions, lookup maps, or a sandboxed parser instead of runtime code compilation.',
    example: {
      bad: 'const fn = new Function("x", `return ${expr}`);',
      good: 'const fn = OPERATIONS[opName];',
    },
  },
  {
    id: 'INJ-007',
    title: 'String Argument in setTimeout / setInterval',
    category: 'injection',
    severity: 'medium',
    confidence: 'high',
    cwe: 'CWE-95',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /\b(?:setTimeout|setInterval)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]+['"])/g,
    message: 'Passing a string to setTimeout/setInterval triggers implicit eval().',
    remediation: 'Pass a function reference or arrow function instead of a code string.',
    example: {
      bad: 'setTimeout(`doWork("${userInput}")`, 100);',
      good: 'setTimeout(() => doWork(userInput), 100);',
    },
  },
  {
    id: 'INJ-008',
    title: 'Potential XSS via innerHTML / outerHTML',
    category: 'injection',
    severity: 'high',
    confidence: 'medium',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript', 'html'],
    pattern: /\.\s*(?:innerHTML|outerHTML)\s*=\s*(?!['"][^'"<]*['"])/g,
    validate: (match, ctx) => {
      const line = ctx.codeLineText || ctx.lineText || '';
      const eqIdx = line.indexOf('=');
      if (eqIdx === -1) return true;
      const rhs = line.slice(eqIdx + 1).trim().replace(/;+\s*$/, '');
      // Skip empty strings and pure hardcoded static HTML/SVG string literals
      if (rhs === "''" || rhs === '""') return false;
      if (/^'[^']*'$/.test(rhs) || /^"[^"]*"$/.test(rhs)) return false;
      if (/^`[^`$]*`$/.test(rhs)) return false;
      // Skip restoring a previously captured element's own innerHTML (e.g. var origIcon = iconEl.innerHTML; ... iconEl.innerHTML = origIcon;)
      if (/^[a-zA-Z_$][\w$]*$/.test(rhs) && Array.isArray(ctx.codeLines)) {
        const lookback = ctx.codeLines.slice(Math.max(0, ctx.line - 30), Math.max(0, ctx.line - 1)).join('\n');
        const savedRe = new RegExp(`\\b(?:const|let|var)\\s+${rhs}\\s*=[^;\\n]*\\.innerHTML\\b`);
        if (savedRe.test(lookback)) return false;
      }
      return true;
    },
    taintBoost: true,
    message: 'Direct assignment to innerHTML/outerHTML can lead to Cross-Site Scripting (XSS).',
    remediation: 'Use textContent for plain text, create DOM nodes safely, or sanitize HTML with DOMPurify before inserting.',
    example: {
      bad: 'el.innerHTML = req.query.bio;',
      good: 'el.textContent = bio;',
    },
  },
  {
    id: 'INJ-009',
    title: 'Potential XSS via document.write()',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript', 'html'],
    pattern: /\bdocument\.write(?:ln)?\s*\(/g,
    validate: (match, ctx) => {
      const line = ctx.codeLineText || ctx.lineText || '';
      const argMatch = /\bdocument\.write(?:ln)?\s*\(([^)]*)\)/.exec(line);
      if (!argMatch) return true;
      const arg = argMatch[1].trim();
      // Skip pure hardcoded constant HTML literals with no concatenation or interpolation
      if (arg === '' || arg === "''" || arg === '""') return false;
      if (/^'[^']*'$/.test(arg) || /^"[^"]*"$/.test(arg) || /^`[^`$]*`$/.test(arg)) return false;
      return true;
    },
    taintBoost: true,
    message: 'document.write() can inject unescaped HTML/scripts and introduce XSS.',
    remediation: 'Use safe DOM manipulation APIs like createElement() and textContent.',
    example: {
      bad: 'document.write("<p>" + name + "</p>");',
      good: 'const p = document.createElement("p"); p.textContent = name;',
    },
  },
  {
    id: 'INJ-010',
    title: 'Unsafe React HTML Injection (dangerouslySetInnerHTML)',
    category: 'injection',
    severity: 'high',
    confidence: 'medium',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:/g,
    taintBoost: true,
    validate: (match, ctx) => !/DOMPurify\.sanitize|sanitizeHtml|xss\(/i.test(ctx.lineText || ''),
    message: 'dangerouslySetInnerHTML used without visible sanitization.',
    remediation: 'Sanitize dynamic HTML with DOMPurify.sanitize() or render JSX elements directly.',
    example: {
      bad: '<div dangerouslySetInnerHTML={{ __html: userBio }} />',
      good: '<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />',
    },
  },
  {
    id: 'INJ-011',
    title: 'Unsafe Vue v-html / Angular bypassSecurityTrust',
    category: 'injection',
    severity: 'high',
    confidence: 'medium',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript', 'html'],
    pattern: /\bv-html\s*=|\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(/g,
    taintBoost: true,
    message: 'Framework HTML escaping explicitly bypassed.',
    remediation: 'Render text with standard bindings or sanitize strictly with DOMPurify before trusting HTML.',
    example: {
      bad: '<div v-html="comment.body"></div>',
      good: '<div>{{ comment.body }}</div>',
    },
  },
  {
    id: 'INJ-012',
    title: 'NoSQL Injection via $where Operator',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-943',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /['"]?\$where['"]?\s*:\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|\w+)/g,
    taintBoost: true,
    message: 'MongoDB $where executes JavaScript on the database server and risks NoSQL injection.',
    remediation: 'Use standard MongoDB query operators with strict input type validation instead of $where.',
    example: {
      bad: 'User.find({ $where: `this.name === "${name}"` });',
      good: 'User.find({ name: String(name) });',
    },
  },
  {
    id: 'INJ-013',
    title: 'Server-Side Template Injection (SSTI)',
    category: 'injection',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-1336',
    owasp: 'A03:2021',
    languages: ['python', 'javascript', 'typescript', 'ruby'],
    pattern: /\b(?:render_template_string|Template)\s*\([^)]*(?:request\.|req\.|params|f['"]|\+|%)/g,
    taintBoost: true,
    message: 'Dynamic/untrusted data appears to be compiled as a template string.',
    remediation: 'Pass user data as template context variables rather than embedding it in the template source.',
    example: {
      bad: 'return render_template_string(f"<h1>Hello {name}</h1>")',
      good: 'return render_template("hello.html", name=name)',
    },
  },
  {
    id: 'INJ-014',
    title: 'Dynamic Regular Expression (Potential ReDoS)',
    category: 'injection',
    severity: 'medium',
    confidence: 'medium',
    cwe: 'CWE-1333',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /\bnew\s+RegExp\s*\(\s*(?:req\.|request\.|ctx\.|params\.|query\.|body\.|user)/g,
    taintBoost: true,
    message: 'RegExp constructed directly from untrusted user input may enable ReDoS attacks.',
    remediation: 'Escape special regex characters or use literal string matching (includes/indexOf) on untrusted input.',
    example: {
      bad: 'const re = new RegExp(req.query.search);',
      good: 'const escaped = req.query.search.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&");',
    },
  },
  {
    id: 'INJ-015',
    title: 'Unescaped HTML Sent in HTTP Response',
    category: 'injection',
    severity: 'high',
    confidence: 'medium',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /\bres\.(?:send|write)\s*\(\s*`[^`]*<[a-z][^`]*\$\{[^}]+\}/gi,
    taintBoost: true,
    message: 'HTML response built with raw template interpolation risks reflected XSS.',
    remediation: 'Use a templating engine with auto-escaping enabled or HTML-escape every interpolated value.',
    example: {
      bad: 'res.send(`<h1>Welcome ${req.query.user}</h1>`);',
      good: 'res.send(`<h1>Welcome ${escapeHtml(req.query.user)}</h1>`);',
    },
  },
  {
    id: 'INJ-016',
    title: 'vm.runInNewContext / vm.runInThisContext Execution',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-94',
    owasp: 'A03:2021',
    languages: ['javascript', 'typescript'],
    pattern: /\bvm\.runIn(?:New|This)?Context\s*\(/g,
    taintBoost: true,
    message: 'Node.js vm module is not a security sandbox and can be escaped to achieve RCE.',
    remediation: 'Do not run untrusted code with node:vm. Use isolated processes, containers, or WebAssembly sandboxes.',
    example: {
      bad: 'vm.runInNewContext(userCode);',
      good: '// Run untrusted code in an isolated container or WASM runtime.',
    },
  },
];
