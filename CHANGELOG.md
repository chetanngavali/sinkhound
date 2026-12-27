# Changelog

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
