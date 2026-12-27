# Analysis Engine & Taint Tracking

Sinkhound is intentionally **zero-runtime-dependency**. Instead of bundling heavyweight external parsers, it combines specialized native Node.js modules for fast, deterministic static analysis.

## Pipeline Overview

1. **File Discovery (`src/walker.js`)** — Recursive traversal with `.gitignore` handling, language detection, binary-file detection, and max file-size limits.
2. **Syntax Tokenization (`src/syntax.js`)** — Lightweight JS/TS lexer classifying spans as `code`, `string`, `template`, or `comment`. Expressions inside `${...}` template literals stay classified as `code`. Code-execution rules (`INJ-003`–`INJ-006`) skip matches strictly inside string literals to cut false positives.
3. **Single-File Context (`src/analyzer.js`)** — Line-preserving comment stripping, inline suppression parsing with `--reason` / `--expires`, sanitizer detection, and **multi-hop taint propagation (up to 5 hops)** with provenance chains (`taintChain`).
4. **Cross-File Taint Graph (`src/taint.js`)** — Supports both **ES modules** (`import` / `export`) and **CommonJS** (`require()` / `module.exports` / `exports.*`):
   - Identifies exported sink functions whose parameters flow into dangerous sinks unsanitized.
   - Identifies exported source functions returning tainted input.
   - Propagates wrapper sinks across files (e.g., `routes.js` → `service.js` → `db.js`).
   - Tags sink findings with `crossFile: true`, `taintSource`, and `taintChain`.
5. **Secret Detection (`src/entropy.js`)** — Shannon entropy checks, placeholder filtering, comment scanning for secrets, and automatic secret masking in reports by default.
6. **Rule Evaluation & Scoring (`src/scanner.js`)** — Deduplicates matches, applies `validate()` hooks, assigns dynamic confidence (boosted on taint, downgraded on recognized sanitizers), computes SHA-256 fingerprints, and calculates the `0–100` score and letter grade (`A+` to `F`).

## Recognized Sanitizers

| Language | Examples |
| :--- | :--- |
| JS / TS | `parseInt`, `parseFloat`, `Number`, `Boolean`, `encodeURIComponent`, `encodeURI`, `DOMPurify.sanitize`, `sanitizeHtml`, `escapeHtml`, `validator.escape`, `path.basename` |
| Python | `int`, `float`, `html.escape`, `markupsafe.escape`, `shlex.quote`, `urllib.parse.quote`, `os.path.basename` |
| PHP | `intval`, `floatval`, `htmlspecialchars`, `htmlentities`, `mysqli_real_escape_string`, `escapeshellarg`, `escapeshellcmd`, `basename`, `filter_var` |
| Go | `strconv.Atoi`, `strconv.ParseInt`, `html.EscapeString`, `url.QueryEscape`, `filepath.Base` |
| Java | `Integer.parseInt`, `Long.parseLong`, `URLEncoder.encode`, `StringEscapeUtils.escapeHtml4` |
| Ruby | `to_i`, `to_f`, `ERB::Util.html_escape`, `CGI.escape`, `Shellwords.escape`, `File.basename` |

## Current Scope & Limitations

- Cross-file taint tracking currently targets **JavaScript and TypeScript** using relative module specifiers.
- Taint analysis is heuristic/summary-based rather than full compiler-level SSA/CFG data-flow analysis.
- Non-JS/TS languages use regex rule matching with comment stripping and single-file taint/sanitizer heuristics.
