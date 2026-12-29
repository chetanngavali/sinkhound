# Analysis Engine, Verification & Taint Tracking

Sinkhound v2.0 is intentionally **zero-runtime-dependency**. Instead of bundling heavyweight external parsers, it combines specialized native Node.js modules for fast, deterministic, evidence-based static analysis.

## Pipeline Overview

1. **File Discovery (`src/walker.js`)** — Recursive traversal with `.gitignore` handling, language detection, binary-file detection, and max file-size limits.
2. **Syntax Tokenization (`src/syntax.js`)** — Lightweight JS/TS lexer classifying spans as `code`, `string`, `template`, or `comment`. Expressions inside `${...}` template literals stay classified as `code`. Code-execution rules (`INJ-003`–`INJ-006`) skip matches strictly inside string literals.
3. **Single-File Context (`src/analyzer.js`)** — Line-preserving comment stripping, inline suppression parsing with `--reason` / `--expires`, sanitizer detection, and multi-hop taint propagation.
4. **Call Graph & Reachability (`src/callgraph.js`, `src/reachability.js`)** — Project-wide function indexing across JS/TS, Python, Go, C/C++, Java, PHP, and Rust; ESM/CJS import & re-export resolution; recursion-safe BFS reachability returning `REACHABLE`, `UNREACHABLE`, or `UNKNOWN` (preserving dynamic-dispatch, reflection, callback, and function-pointer uncertainty).
5. **Modular Taint Verification (`src/taint.js`, `src/taint/*`)** — Dedicated `sources.js`, `sinks.js`, `sanitizers.js`, `propagation.js`, `flow.js`, and `verification.js` modules. Distinguishes `effective`, `wrong-context`, and `unverified-name-only` sanitizers (never trusting sanitizer names blindly) and recognizes parameterized SQL queries.
6. **Memory-Safety Analysis (`src/memory/*`)** — Buffer capacity extraction, integer overflow/narrowing checks, `malloc(strlen(s))` under-allocation, copy/format bounds checks, and off-by-one/UAF/double-free indicators.
7. **Platform & Sandbox Boundaries (`src/platform.js`)** — Preprocessor stack parsing (`#ifdef`/`#ifndef`/`#if`/`#elif`/`#else`/`#endif`), Windows/Linux/macOS/Android/WASM exposure checks, and `CONTAINED_IN_SANDBOX` containment safeguards.
8. **Unified Classification (`src/classifier.js`, `src/verifier.js`)** — Produces 7-section verification records (`RULE` → `TAINT` → `CALL GRAPH` → `MEMORY` → `PLATFORM` → `SANDBOX` → `ASSESSMENT`). Enforces strict separation between confidence and severity, requires concrete taint or memory proof for `confirmed`, preserves conflicts/missing evidence, and never silently suppresses uncertain findings.
9. **Secret Detection (`src/entropy.js`)** — Shannon entropy checks, placeholder filtering, comment scanning for secrets, and automatic secret masking in reports by default.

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
