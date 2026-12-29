/**
 * Language-specific high-signal dangerous sinks for Python, PHP, Go, Java,
 * Ruby, C/C++, Rust, and Shell scripts.
 */
export const languageRules = [
  // Python
  {
    id: 'PY-001',
    title: 'Python Command Injection via os.system / subprocess shell=True',
    category: 'injection',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    languages: ['python'],
    pattern: /\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\([^;\n]*shell\s*=\s*True/g,
    taintBoost: true,
    message: 'Python shell execution risks command injection if arguments include untrusted input.',
    remediation: 'Use subprocess.run([...], shell=False) with an argument list and validate user input.',
    example: {
      bad: 'subprocess.run(f"grep {term} log.txt", shell=True)',
      good: 'subprocess.run(["grep", term, "log.txt"], shell=False, check=True)',
    },
  },
  {
    id: 'PY-002',
    title: 'Python SQL Injection via f-string / format()',
    category: 'injection',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    languages: ['python'],
    pattern: /\bexecute\s*\(\s*(?:f['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'"]*\{|['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'"]*['"]\s*(?:%|\.format\s*\())/gi,
    taintBoost: true,
    message: 'Python database query uses string formatting instead of parameterized placeholders.',
    remediation: 'Pass query parameters as a tuple/dict argument: cursor.execute("SELECT ... WHERE id = %s", (user_id,)).',
    example: {
      bad: 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
      good: 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
    },
  },
  {
    id: 'PY-003',
    title: 'Python Dynamic exec() Call',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-95',
    owasp: 'A03:2021',
    languages: ['python'],
    pattern: /(?<![.\w])exec\s*\(/g,
    taintBoost: true,
    message: 'Python exec() executes arbitrary dynamic code.',
    remediation: 'Avoid exec(). Use ast.literal_eval() for literals or explicit function mapping.',
    example: {
      bad: 'exec(user_code)',
      good: 'value = ast.literal_eval(raw_value)',
    },
  },
  // PHP
  {
    id: 'PHP-001',
    title: 'PHP Command Execution Sink',
    category: 'injection',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    languages: ['php'],
    pattern: /\b(?:shell_exec|passthru|system|proc_open|popen)\s*\([^;\n]*\$/g,
    validate: (match, ctx) => {
      const line = ctx.codeLineText || ctx.lineText || '';
      // Safe PHP 7.4+/8.x array-arg proc_open with bypass_shell => true disables shell invocation
      if (/\bproc_open\s*\(/.test(line) && /['"]bypass_shell['"]\s*=>\s*true/i.test(line)) {
        return false;
      }
      return true;
    },
    taintBoost: true,
    message: 'Variable passed to PHP OS command execution function.',
    remediation: 'Avoid shell execution or strictly allowlist arguments and wrap with escapeshellarg().',
    example: {
      bad: 'system("ping -c 1 " . $_GET["host"]);',
      good: '// Validate host against an allowlist and use escapeshellarg($host).',
    },
  },
  {
    id: 'PHP-002',
    title: 'PHP Local/Remote File Inclusion via Untrusted Input',
    category: 'filesystem',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-98',
    owasp: 'A03:2021',
    languages: ['php'],
    pattern: /(?<![:a-zA-Z0-9_'"])\b(?:include|include_once|require|require_once)\b\s*(?:\(\s*|\s+)[^;\n]*\$[a-zA-Z_]\w*/g,
    validate: (match, ctx) => {
      const line = ctx.codeLineText || ctx.lineText || '';
      // Must be an actual statement/call, not inside a string literal like 'Title is required...'
      if (!/^\s*(?:@?(?:include|include_once|require|require_once)\b|return\s+@?(?:include|include_once|require|require_once)\b|[a-zA-Z_$][\w$]*\s*=\s*@?(?:include|include_once|require|require_once)\b)/.test(line)) {
        return false;
      }
      if (/\$_(?:GET|POST|REQUEST|COOKIE)\b/.test(line)) return true;
      for (const [key, info] of ctx.taintedVars.entries()) {
        if (ctx.scopeId !== null && ctx.scopeId !== undefined && info.scopeId !== undefined && info.scopeId !== ctx.scopeId) {
          continue;
        }
        const name = info.name || key;
        if (name.startsWith('$') && line.includes(name)) return true;
      }
      return false;
    },
    taintBoost: true,
    message: 'Untrusted input or tainted variable passed to include/require (LFI/RFI risk).',
    remediation: 'Map allowed page names through a strict static allowlist before requiring any file.',
    example: {
      bad: 'include($_GET["page"] . ".php");',
      good: '$pages = ["home" => "home.php"]; include($pages[$_GET["page"]] ?? "home.php");',
    },
  },
  {
    id: 'PHP-003',
    title: 'PHP Direct Unescaped Echo of Superglobal (XSS)',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    languages: ['php'],
    pattern: /\b(?:echo|print)\s+[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b/g,
    validate: (match, ctx) => !/htmlspecialchars|htmlentities|strip_tags/.test(ctx.lineText || ''),
    message: 'PHP outputs raw request superglobal without HTML escaping.',
    remediation: 'Escape output with htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8").',
    example: {
      bad: 'echo "Hello " . $_GET["name"];',
      good: 'echo "Hello " . htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8");',
    },
  },
  // Go
  {
    id: 'GO-001',
    title: 'Go Shell Execution with sh -c / bash -c',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    languages: ['go'],
    pattern: /\bexec\.Command(?:Context)?\s*\([^;\n]*["'](?:sh|bash|cmd(?:\.exe)?)["']\s*,\s*["'](?:-c|\/c)["']/g,
    taintBoost: true,
    message: 'Go invokes a shell interpreter, risking command injection with dynamic arguments.',
    remediation: 'Invoke the target binary directly via exec.Command("binary", arg1, arg2) without a shell wrapper.',
    example: {
      bad: 'exec.Command("sh", "-c", "ls "+dir).Run()',
      good: 'exec.Command("ls", dir).Run()',
    },
  },
  {
    id: 'GO-002',
    title: 'Go SQL Query Constructed with fmt.Sprintf',
    category: 'injection',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    languages: ['go'],
    pattern: /\bfmt\.Sprintf\s*\(\s*["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*%[sv]/gi,
    taintBoost: true,
    message: 'SQL statement formatted with fmt.Sprintf() risks SQL injection.',
    remediation: 'Use parameterized queries with placeholders ($1, ?) via db.Query/db.Exec.',
    example: {
      bad: 'db.Query(fmt.Sprintf("SELECT * FROM users WHERE email = \'%s\'", email))',
      good: 'db.Query("SELECT * FROM users WHERE email = $1", email)',
    },
  },
  // Java
  {
    id: 'JAVA-001',
    title: 'Java Runtime.exec() Command Injection Risk',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    languages: ['java'],
    pattern: /\bRuntime\.getRuntime\(\)\.exec\s*\(/g,
    taintBoost: true,
    message: 'Runtime.exec() parses strings inconsistently and risks command injection.',
    remediation: 'Use ProcessBuilder with a list of explicit arguments and validate untrusted values.',
    example: {
      bad: 'Runtime.getRuntime().exec("cat " + filename);',
      good: 'new ProcessBuilder("cat", safeFilename).start();',
    },
  },
  // C / C++
  {
    id: 'CPP-001',
    title: 'Unsafe C/C++ Buffer Function (gets / strcpy / strcat / sprintf)',
    category: 'memory',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-120',
    owasp: 'A06:2021',
    languages: ['c', 'cpp'],
    pattern: /\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(/g,
    message: 'Unbounded C string/buffer function can cause stack or heap buffer overflows.',
    remediation: 'Use bounded alternatives: fgets(), strncpy()/strlcpy(), strncat()/strlcat(), and snprintf().',
    example: {
      bad: 'strcpy(dest, userInput);',
      good: 'snprintf(dest, sizeof(dest), "%s", userInput);',
    },
  },
  // Ruby
  {
    id: 'RB-001',
    title: 'Ruby XSS via html_safe / raw()',
    category: 'injection',
    severity: 'high',
    confidence: 'medium',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    languages: ['ruby'],
    pattern: /\.html_safe\b|\braw\s*\([^)]*params/g,
    taintBoost: true,
    message: 'Rails auto-escaping bypassed via html_safe or raw().',
    remediation: 'Let Rails auto-escape ERB output or sanitize explicitly with sanitize().',
    example: {
      bad: '<%= params[:bio].html_safe %>',
      good: '<%= sanitize(params[:bio]) %>',
    },
  },
  // Rust
  {
    id: 'RS-001',
    title: 'Rust Shell Invocation via Command::new("sh")',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    languages: ['rust'],
    pattern: /Command::new\s*\(\s*"(?:sh|bash|cmd)"\s*\)/g,
    taintBoost: true,
    message: 'Spawning a shell in Rust can introduce command injection if dynamic strings are passed.',
    remediation: 'Invoke the executable directly with Command::new("program").arg(user_arg).',
    example: {
      bad: 'Command::new("sh").arg("-c").arg(format!("ls {}", dir)).status()?;',
      good: 'Command::new("ls").arg(dir).status()?;',
    },
  },
  // Shell
  {
    id: 'SH-001',
    title: 'Shell Dynamic eval Execution',
    category: 'injection',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    languages: ['shell'],
    pattern: /(?:^|[;&|]\s*)eval\s+["']?\$[\w{]/gm,
    message: 'Shell eval with variable expansion risks arbitrary command execution.',
    remediation: 'Replace eval with bash arrays, associative lookups, or case statements.',
    example: {
      bad: 'eval "$USER_CMD"',
      good: 'case "$action" in start) start_service ;; esac',
    },
  },
];
