# Changelog

## 2.2.0 (2026-12-29)

- Added execution-context and input provenance classifier (`src/context.js`):
  - Multi-signal execution contexts: `production`, `test`, `build`, `dev`, `generated`, `third-party`.
  - Input provenance classification: `CONSTANT`, `TRUSTED`, `UNTRUSTED`, `UNKNOWN` (never treats `UNKNOWN` as safe).
- Improved `INJ-009` (`document.write()`) in `src/rules/injection.js` to skip pure constant HTML literals while continuing to flag dynamic/untrusted HTML.
- Added additive v2.2.0 classification metadata in `src/verifier.js`: `executionContext`, `provenance`, `contextClass` (`CONFIRMED`, `HIGH_CONFIDENCE`, `NEEDS_REVIEW`, `LIKELY_FALSE_POSITIVE`, `INFORMATIONAL`), and `contextReason`.
  - Test-context findings without untrusted input are classified `INFORMATIONAL` and retained in `report.observations` / `stats.observations`.
  - Build-time scripts/generators with untrusted input remain `HIGH_CONFIDENCE` (never silenced as safe).
- Added `--all-findings` / `--include-all` CLI option and `actionableOnly` / `includeAll` scanner options.
- Added Tor Browser / context-aware regression tests in `test/context-v22.test.js`.
- Preserved all 81 built-in rules, backward compatibility, and zero runtime/dev dependencies.

## 2.1.0 (2026-12-29)

- Added constant-format width estimator (`estimateMaxFormatLength()`) in `src/memory/copy-analysis.js` for `sprintf()`:
  - Bounded integer/char/pointer formats fitting destination capacity (e.g. `sprintf(buf, "%d", count)` into `char buf[32]`) are classified `fits` (`PROTECTED`) instead of falsely flagged as overflow.
  - Bounded formats exceeding destination capacity (e.g. `sprintf(buf, "%d", count)` into `char buf[4]`) are classified `overflow` (`LIKELY_EXPLOITABLE`).
  - Unbounded `%s` / dynamic formats into larger buffers return `unknown-source-length` (`NEEDS_REVIEW`).
- Added multi-language regression benchmark harness (`src/benchmark.js`, `runBenchmark()`, `DEFAULT_BENCHMARK_CASES`) evaluating separate True-Positive and False-Positive corpora across JS/TS, Python, PHP, C/C++, Go, Java, and Ruby, reporting precision, recall, false-positive rate, and per-language coverage.
- Added benchmark & `sprintf` precision regression tests in `test/benchmark.test.js`.
- Preserved all 81 existing rules and zero runtime/dev dependencies.

## 2.0.3 (2026-12-29)

- Added per-method scope tracking for PHP taint analysis (`src/analyzer.js`, `src/scanner.js`, `PHP-002`) so tainted local variables in one method no longer bleed into unrelated methods in the same class.
- Updated `INJ-002` (`src/rules/injection.js`) to skip parameterized PHP `implode()` clause builders executed with bound `$params` / `$bindData` / `:placeholder` queries.
- Updated `INJ-008` (`src/rules/injection.js`) to skip restoring a previously captured `.innerHTML` snapshot variable (e.g. `origIcon`).
- Added 3 regression tests in `test/false-positives.test.js` (120/120 tests passing).

## 2.0.2 (2026-12-29)

- Eliminated 4 high-impact real-world false-positive bugs reported from PHP/JS triage:
  - **`PHP-002`**: Added closing word boundary and statement-position check so strings like `"Title is required..."` and array keys like `':requirements'` are no longer flagged as file inclusion.
  - **`PHP-001`**: Skips safe array-arg `proc_open(..., ['bypass_shell' => true])` calls where shell execution is explicitly disabled.
  - **`INJ-002`**: Requires actual SQL clause syntax (`SELECT ... FROM`, `INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`) and skips `error_log()`, `fwrite()`, `fetch()`, `form.action`, `textContent`, and `<form>` URL concatenations.
  - **`INJ-008`**: Skips empty strings and pure hardcoded static HTML/SVG string literals assigned to `innerHTML` / `outerHTML`.
- Added regression tests in `test/false-positives.test.js` covering all 4 fixes (117/117 tests passing).

## 2.0.1 (2026-12-29)

- Fixed truncated stdout output on Linux/macOS pipes for large JSON/SARIF reports by setting `process.exitCode` instead of calling `process.exit()` in `bin/sinkhound.js`.

## 2.0.0 (2026-12-29)

**Sinkhound v2.0.0 — Evidence-Based Static Application Security Testing**

- **Verification Engine (`src/verifier.js`)**: Adds per-finding evidence records, context extraction, invocation detection, dead/unreachable-code checks, platform-guard awareness, and unified 7-section verification reports (`RULE` → `TAINT` → `CALL GRAPH` → `MEMORY` → `PLATFORM` → `SANDBOX` → `ASSESSMENT`).
- **Call Graph & Reachability (`src/callgraph.js`, `src/reachability.js`)**: Project-wide caller tracing across ESM/CJS imports and re-exports, recursion-safe BFS reachability (`REACHABLE` / `UNREACHABLE` / `UNKNOWN`), and dynamic-dispatch uncertainty preservation.
- **Modular Taint Verification (`src/taint/`)**: Dedicated source, sink, context-sensitive sanitizer, propagation, flow, and verification modules (never trusting sanitizer names blindly, detecting parameterized SQL queries, and reusing `src/taint.js`).
- **Memory-Safety Analysis (`src/memory/`)**: Buffer capacity extraction, integer overflow/narrowing checks, under-allocation (`malloc(strlen(s))`), source-vs-destination copy/format checks, and off-by-one/UAF/double-free indicators.
- **Platform & Sandbox Boundaries (`src/platform.js`)**: Preprocessor stack parsing (`#ifdef`/`#ifndef`/`#if`/`#elif`/`#else`/`#endif`), Windows/Linux/macOS/Android/WASM exposure checks, and `CONTAINED_IN_SANDBOX` containment safeguards.
- **Unified Classification & Reporting (`src/classifier.js`)**: Strict confidence-vs-severity separation, evidence-gated `confirmed` verdict invariant, explicit conflict & missing-evidence tracking, and consistent verification summaries across JSON, Markdown, and Pretty reporters.
- **Release-Candidate Audit**: 113/113 automated tests passing (including 10 RC tests), 81 built-in rules preserved, and zero runtime/dev dependencies.

## 2.0.0-beta.1 (2026-12-29)

- Added unified evidence-based classifier (`src/classifier.js`) consolidating rule, taint, call graph, memory-safety, platform, and sandbox evidence.
- Enforced strict invariants:
  - Confidence is strictly separated from severity (severity is never mutated).
  - No finding is labelled `confirmed` without concrete taint-flow or memory-safety proof on an active invocation.
  - Conflicting and missing evidence are explicitly preserved (`conflicts`, `missingEvidence`).
  - Uncertain findings are never silently suppressed; original finding metadata is preserved for auditability.
- Added `groupFindings()` (by verdict, severity, and verification status), `buildClassificationSummary()`, and `validateClassificationInvariants()`.
- Updated Markdown and Pretty reporters with Verification Summary breakdowns, verdict/confidence tags, and conflict indicators (JSON retains full structured verification & classification payloads).
- Existing 81 rules, CLI compatibility, and zero runtime dependencies remain unchanged.

## 2.0.0-alpha.4 (2026-12-29)

- Added zero-dependency memory-safety analysis engine under `src/memory/`:
  - `src/memory/buffer-analysis.js` — stack/heap buffer capacity and string literal length extraction.
  - `src/memory/integer-analysis.js` — allocation arithmetic overflow and integer narrowing detection.
  - `src/memory/allocation-analysis.js` — `malloc(strlen(s))` missing-NUL under-allocation and unchecked allocation checks.
  - `src/memory/copy-analysis.js` — source length vs. destination capacity comparison for `strcpy`/`strcat`/`sprintf`/`vsprintf`/`strncpy`/`snprintf`/`memcpy`/`memmove`, plus dynamic format-string detection.
  - `src/memory/bounds-analysis.js` — off-by-one loops, use-after-free, and double-free indicators.
  - `src/memory/verification.js` — evidence-based memory-safety verdicts (`LIKELY_EXPLOITABLE`, `PROTECTED`, `NEEDS_REVIEW`, `LIKELY_FALSE_POSITIVE`).
- Added platform, conditional-compilation (`#ifdef`/`#ifndef`/`#if`/`#elif`/`#else`/`#endif`), and sandbox/trust-boundary analyzer (`src/platform.js`), including `evaluatePlatformExposure()` and `CONTAINED_IN_SANDBOX` safeguard.
- Added unified 7-section verification report (`finding.verification.unified` and `formatUnifiedVerification()`) combining rule, taint, call graph, memory safety, platform restrictions, sandbox boundaries, and final assessment.
- Preserved all 81 existing rules, CLI behavior, and zero runtime dependencies.

## 2.0.0-alpha.3 (2026-12-29)

- Added modular zero-dependency taint verification pipeline under `src/taint/` (reusing `src/taint.js` for cross-file link resolution):
  - `src/taint/sources.js` — HTTP requests, URL/query params, file/env inputs, IPC messages, JSON inputs, network sockets, and CLI inputs.
  - `src/taint/sinks.js` — SQL, command, HTML/XSS, JS execution, filesystem, deserialization, memory-unsafe sinks, plus parameterized SQL query detection.
  - `src/taint/sanitizers.js` — context-sensitive sanitizer validation distinguishing `effective`, `wrong-context`, `unverified-name-only`, and `none` (never trusts sanitizer names blindly).
  - `src/taint/propagation.js` — multi-hop assignment, object property, concatenation, and template-literal propagation.
  - `src/taint/flow.js` — source-to-sink flow builder (`SOURCE → ... → SINK`) and `formatTaintFlow()` formatter.
  - `src/taint/verification.js` — evidence-based taint verdict classifier (`LIKELY_EXPLOITABLE`, `PROTECTED`, `UNKNOWN`, `LIKELY_FALSE_POSITIVE`, `NEEDS_REVIEW`).
- Integrated `finding.verification.taint` into `src/verifier.js` and `src/scanner.js`, and re-exported all taint verification helpers from `src/index.js`.
- Preserved all 81 existing detection rules, reachability safeguards, and zero runtime dependencies.

## 2.0.0-alpha.2 (2026-12-29)

- Added zero-dependency project-wide call graph indexer (`src/callgraph.js`) supporting direct calls, ES module imports/default imports/re-exports (`export { ... } from`, `export * from`), CommonJS `require()` / `module.exports`, namespace calls, and cross-file caller edges.
- Added conservative, recursion-safe reachability engine (`src/reachability.js`) classifying functions as `REACHABLE`, `UNREACHABLE`, or `UNKNOWN` with shortest `callPath` tracking and formatted call trees.
- Preserved dynamic-dispatch uncertainty: dynamic `import()`, reflection, `globalThis[name]()` calls, `eval`/`Function`, callbacks, function pointers, virtual methods, and plugin registration return `UNKNOWN` instead of falsely marking code dead.
- Integrated call graph and reachability evidence into `src/verifier.js` and `src/scanner.js` (`finding.verification.reachability`, `stats.callGraph`, `stats.reachability`). Reachability alone never escalates a finding to `confirmed` without attacker-control evidence.
- Existing v1.3.0 detection rules and zero runtime dependencies remain unchanged.

## 2.0.0-alpha.1 (2026-12-29)

- Added zero-dependency evidence-based verification engine (`src/verifier.js`) without changing existing detection rules or dependency architecture.
- Added per-finding `verification` records with `verdict` (`confirmed` | `likely` | `needs-review` | `likely-false-positive`), evidence score (`0–100`), structured `evidence` array, human-readable `explanation`, and `context` (enclosing function, export status, invocation kind, unreachable indicator, platform guard).
- Added `stats.verification` verdict summary counts to scan reports.
- Added helper exports: `verifyFinding`, `summarizeVerification`, `extractFindingContext`, `detectFunctionInvocation`, `detectDeadOrUnreachableCode`, and `detectPlatformGuards`.

## 1.3.0 (2026-12-27)

- Added reusable composite GitHub Action (`action.yml`) and `.pre-commit-hooks.yaml`.
- Added 3 supply-chain / CI security rules (now **81 built-in rules**): `SUP-012` (unpinned GitHub Actions), `SUP-013` (`permissions: write-all`), and `SUP-014` (suspicious `package.json` lifecycle scripts).
- Added `sinkhound hook install` CLI command to install a Git pre-commit hook running `--changed-only --fail-on high`.
- Added suppression governance: `sinkhound-ignore` / `sinkhound-ignore-next-line` now support `--reason "..."` and `--expires YYYY-MM-DD`; expired suppressions are automatically re-surfaced with `expiredSuppression: true`.
- Added CI policy controls: `--ignore-tests`, `--max-findings <n>`, and `--fail-on-new` (with `--compare`).
- Upgraded cross-file taint tracking (`src/taint.js`) with CommonJS (`require()` / `module.exports`) support, exported source functions, and multi-hop wrapper sink forwarding (`routes.js` → `service.js` → `db.js`).

## 1.2.0 (2026-12-27)

- Added zero-dependency cross-file JS/TS taint symbol graph (`src/taint.js`) linking tainted callers to exported sink functions across relative ES module imports.
- Added scan comparison (`--compare <old-report.json>` and `compareReports()`) reporting `new`, `fixed`, and `unchanged` findings by SHA-256 fingerprint.
- Added Git diff scan mode (`--changed-only` and `getChangedFiles()`) to scan only modified and untracked files in a Git repository.
- Updated HTML, Markdown, and SARIF reporters to surface `sanitized`, `sanitizer`, `crossFile`, `taintChain`, `comparison`, and `suppressedDetails` audit entries.
- Re-exported `VERSION`, `compareReports`, and `getChangedFiles` from `src/index.js`, eliminating the remaining hardcoded version constant.

## 1.1.0 (2026-12-27)

- Added zero-dependency JS/TS tokenizer (`src/syntax.js`) to distinguish executable code from string literals, comments, and template literal text (while keeping `${...}` expressions classified as code).
- Reduced false positives for code-execution rules (`INJ-003`–`INJ-006`) by skipping matches strictly inside JS/TS string literals.
- Upgraded single-file taint tracking in `src/analyzer.js` from 2-hop to multi-hop propagation (up to 5 hops) with full provenance chains (`taintChain`).
- Added language-aware sanitizer recognition (`parseInt`, `Number`, `encodeURIComponent`, `DOMPurify.sanitize`, `escapeHtml`, `path.basename`, `shlex.quote`, `html.escape`, `htmlspecialchars`, `escapeshellarg`, `strconv.Atoi`, `Integer.parseInt`, etc.) that marks findings as `sanitized` and downgrades confidence instead of boosting to `high`.
- Added suppression auditing (`suppressedDetails` per finding/line) and test-path awareness (`inTestFile`) in scan reports.
- Unified version reporting so `src/scanner.js` and `src/cli.js` read `VERSION` directly from `package.json`.

## 1.0.0 (2026-12-23)

- Initial release of **Sinkhound** — zero-dependency Node.js (ESM) source code vulnerability scanner.
- Added 78 multi-language security rules mapped to CWE and OWASP Top 10 (2021).
- Added lightweight single-file taint tracking (2-hop propagation) for JS/TS, Python, PHP, Go, Java, and Ruby.
- Added Shannon entropy secret verification, placeholder rejection, comment scanning for secrets, and automatic secret masking.
- Added `.gitignore`-aware recursive directory walker with binary detection and file size limits.
- Added inline suppressions (`sinkhound-ignore`, `sinkhound-ignore-next-line`), `.sinkhoundrc.json` config, and baseline support (`--baseline`, `--write-baseline`).
- Added 6 report formats: `pretty`, `json`, `sarif` (2.1.0), `html` (zero-CDN interactive dark dashboard with XSS-safe DOM rendering), `markdown`, and `compact`.
- Added CLI subcommands: `init`, `rules`, and `explain <RULE_ID>`, plus full ESM programmatic API.
