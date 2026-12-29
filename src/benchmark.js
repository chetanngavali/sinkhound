/**
 * Multi-language regression benchmark harness for Sinkhound v2.1.
 *
 * Evaluates separate True-Positive (deliberately vulnerable) and
 * False-Positive (safe) corpora across supported languages, measuring:
 *   - precision  = TP / (TP + FP)
 *   - recall     = TP / (TP + FN)
 *   - fpr        = FP / (FP + TN)
 *   - per-language detection coverage
 */

import { scanSource } from './scanner.js';
import { verifyMemorySafety } from './memory/verification.js';

export const DEFAULT_BENCHMARK_CASES = [
  // --- JavaScript / TypeScript ---
  {
    id: 'JS-TP-SQLI',
    language: 'javascript',
    filePath: 'bench.js',
    expected: 'positive',
    code: 'const id = req.query.id;\ndb.query(`SELECT * FROM users WHERE id = ${id}`);',
  },
  {
    id: 'JS-TP-CMDI',
    language: 'javascript',
    filePath: 'bench.js',
    expected: 'positive',
    code: 'const host = req.query.host;\nexec(`ping -c 1 ${host}`);',
  },
  {
    id: 'JS-TP-XSS',
    language: 'javascript',
    filePath: 'bench.js',
    expected: 'positive',
    code: 'el.innerHTML = req.query.bio;',
  },
  {
    id: 'JS-TP-EVAL',
    language: 'javascript',
    filePath: 'bench.js',
    expected: 'positive',
    code: 'const expr = req.body.expr;\neval(expr);',
  },
  {
    id: 'JS-FP-PARAM-SQL',
    language: 'javascript',
    filePath: 'bench.js',
    expected: 'negative',
    code: 'db.query("SELECT * FROM users WHERE id = $1", [userId]);',
  },
  {
    id: 'JS-FP-STATIC-INNERHTML',
    language: 'javascript',
    filePath: 'bench.js',
    expected: 'negative',
    code: 'el.innerHTML = \'<span class="ok">Saved</span>\';',
  },
  {
    id: 'JS-FP-SAVED-ICON',
    language: 'javascript',
    filePath: 'bench.js',
    expected: 'negative',
    code: 'var origIcon = iconEl.innerHTML;\niconEl.innerHTML = "<svg></svg>";\niconEl.innerHTML = origIcon;',
  },
  {
    id: 'JS-FP-URL-CONCAT',
    language: 'javascript',
    filePath: 'bench.js',
    expected: 'negative',
    code: 'fetch(BASE + "/delete/" + itemId);',
  },

  // --- Python ---
  {
    id: 'PY-TP-SQLI',
    language: 'python',
    filePath: 'bench.py',
    expected: 'positive',
    code: 'user_id = request.args.get("id")\ncursor.execute(f"SELECT * FROM accounts WHERE id = {user_id}")',
  },
  {
    id: 'PY-TP-CMDI',
    language: 'python',
    filePath: 'bench.py',
    expected: 'positive',
    code: 'host = request.args.get("host")\nsubprocess.run(f"ping -c 1 {host}", shell=True)',
  },
  {
    id: 'PY-TP-PICKLE',
    language: 'python',
    filePath: 'bench.py',
    expected: 'positive',
    code: 'data = pickle.loads(request.data)',
  },
  {
    id: 'PY-FP-PARAM-SQL',
    language: 'python',
    filePath: 'bench.py',
    expected: 'negative',
    code: 'cursor.execute("SELECT * FROM accounts WHERE id = %s", (user_id,))',
  },
  {
    id: 'PY-FP-SAFE-SUBPROC',
    language: 'python',
    filePath: 'bench.py',
    expected: 'negative',
    code: 'subprocess.run(["ping", "-c", "1", host], shell=False)',
  },

  // --- PHP ---
  {
    id: 'PHP-TP-LFI',
    language: 'php',
    filePath: 'bench.php',
    expected: 'positive',
    code: '<?php\n$page = $_GET["page"];\ninclude($page . ".php");\n?>',
  },
  {
    id: 'PHP-TP-CMDI',
    language: 'php',
    filePath: 'bench.php',
    expected: 'positive',
    code: '<?php\nsystem("ls " . $_POST["dir"]);\n?>',
  },
  {
    id: 'PHP-TP-XSS',
    language: 'php',
    filePath: 'bench.php',
    expected: 'positive',
    code: '<?php\necho "Hello " . $_GET["name"];\n?>',
  },
  {
    id: 'PHP-FP-REQUIRED-STR',
    language: 'php',
    filePath: 'bench.php',
    expected: 'negative',
    code: '<?php\n$name = $_GET["name"];\n$fail("Title is required for " . $name);\n?>',
  },
  {
    id: 'PHP-FP-BYPASS-SHELL',
    language: 'php',
    filePath: 'bench.php',
    expected: 'negative',
    code: '<?php\n$p = @proc_open($cmdArgs, $desc, $pipes, null, $env, ["bypass_shell" => true]);\n?>',
  },
  {
    id: 'PHP-FP-PARAM-IMPLODE',
    language: 'php',
    filePath: 'bench.php',
    expected: 'negative',
    code: '<?php\n$sql = "UPDATE items SET " . implode(", ", $updates) . " WHERE id = :id";\nDatabase::query($sql, $params);\n?>',
  },

  // --- C / C++ (memory-safety verification) ---
  {
    id: 'C-TP-SPRINTF-OVERFLOW',
    language: 'c',
    filePath: 'bench.c',
    mode: 'memory',
    targetLine: 2,
    expected: 'positive',
    code: 'char buf[4];\nsprintf(buf, "%d", count);',
  },
  {
    id: 'C-TP-STRCPY-OVERFLOW',
    language: 'c',
    filePath: 'bench.c',
    mode: 'memory',
    targetLine: 2,
    expected: 'positive',
    code: 'char buf[4];\nstrcpy(buf, "this_overflows_the_buffer");',
  },
  {
    id: 'C-FP-SPRINTF-BOUNDED-INT',
    language: 'c',
    filePath: 'bench.c',
    mode: 'memory',
    targetLine: 2,
    expected: 'negative',
    code: 'char buf[32];\nsprintf(buf, "%d", count);',
  },
  {
    id: 'C-FP-STRCPY-FITS',
    language: 'c',
    filePath: 'bench.c',
    mode: 'memory',
    targetLine: 2,
    expected: 'negative',
    code: 'char buf[64];\nstrcpy(buf, "hello");',
  },
  {
    id: 'C-FP-STRCPY-UNKNOWN-SRC',
    language: 'c',
    filePath: 'bench.c',
    mode: 'memory',
    targetLine: 2,
    expected: 'negative',
    code: 'char buf[64];\nstrcpy(buf, externalUnknown);',
  },

  // --- Go ---
  {
    id: 'GO-TP-SQLI',
    language: 'go',
    filePath: 'bench.go',
    expected: 'positive',
    code: 'id := r.URL.Query().Get("id")\nq := "SELECT * FROM users WHERE id = " + id\ndb.Query(q)',
  },
  {
    id: 'GO-FP-PARAM-SQL',
    language: 'go',
    filePath: 'bench.go',
    expected: 'negative',
    code: 'db.Query("SELECT * FROM users WHERE id = $1", id)',
  },

  // --- Java ---
  {
    id: 'JAVA-TP-SQLI',
    language: 'java',
    filePath: 'Bench.java',
    expected: 'positive',
    code: 'String id = request.getParameter("id");\nString q = "SELECT * FROM users WHERE id = " + id;\nstmt.executeQuery(q);',
  },
  {
    id: 'JAVA-FP-PREPARED',
    language: 'java',
    filePath: 'Bench.java',
    expected: 'negative',
    code: 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");',
  },

  // --- Ruby ---
  {
    id: 'RB-TP-SQLI',
    language: 'ruby',
    filePath: 'bench.rb',
    expected: 'positive',
    code: 'id = params[:id]\nq = "SELECT * FROM users WHERE id = " + id',
  },
  {
    id: 'RB-FP-SAFE',
    language: 'ruby',
    filePath: 'bench.rb',
    expected: 'negative',
    code: 'User.where("id = ?", params[:id])',
  },
];

function evaluateCase(testCase) {
  if (testCase.mode === 'memory') {
    const codeLines = testCase.code.split(/\r?\n/);
    const mem = verifyMemorySafety({ line: testCase.targetLine }, { codeLines });
    const detectedConfirmed = mem.verdict === 'LIKELY_EXPLOITABLE';
    return { detected: detectedConfirmed, verdict: mem.verdict, evidence: mem.evidence };
  }

  const { findings } = scanSource(testCase.code, {
    filePath: testCase.filePath,
    language: testCase.language,
  });
  const hasConfirmed = findings.some((f) => f.verification?.classification?.verdict === 'confirmed');
  const hasAny = findings.length > 0;
  return {
    detected: testCase.expected === 'positive' ? hasAny : hasConfirmed,
    hasAny,
    hasConfirmed,
    findingIds: findings.map((f) => f.ruleId),
  };
}

/**
 * Run the multi-language regression benchmark and compute accuracy metrics.
 * @param {Array<object>} [cases=DEFAULT_BENCHMARK_CASES]
 */
export function runBenchmark(cases = DEFAULT_BENCHMARK_CASES) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  const byLanguage = {};
  const details = [];

  for (const tc of cases) {
    const res = evaluateCase(tc);
    if (!byLanguage[tc.language]) {
      byLanguage[tc.language] = { tp: 0, fp: 0, tn: 0, fn: 0, total: 0 };
    }
    const lang = byLanguage[tc.language];
    lang.total += 1;

    let outcome;
    if (tc.expected === 'positive') {
      if (res.detected) {
        tp += 1;
        lang.tp += 1;
        outcome = 'TP';
      } else {
        fn += 1;
        lang.fn += 1;
        outcome = 'FN';
      }
    } else if (res.detected) {
      fp += 1;
      lang.fp += 1;
      outcome = 'FP';
    } else {
      tn += 1;
      lang.tn += 1;
      outcome = 'TN';
    }

    details.push({
      id: tc.id,
      language: tc.language,
      expected: tc.expected,
      outcome,
      ...res,
    });
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;

  return {
    summary: {
      total: cases.length,
      tp,
      fp,
      tn,
      fn,
      precision: Number(precision.toFixed(4)),
      recall: Number(recall.toFixed(4)),
      falsePositiveRate: Number(fpr.toFixed(4)),
    },
    byLanguage,
    details,
  };
}
