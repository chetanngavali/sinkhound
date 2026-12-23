# Changelog

## 1.0.0 (2026-12-23)

- Initial release of **Sinkhound** — zero-dependency Node.js (ESM) source code vulnerability scanner.
- Added 78 multi-language security rules mapped to CWE and OWASP Top 10 (2021).
- Added lightweight single-file taint tracking (2-hop propagation) for JS/TS, Python, PHP, Go, Java, and Ruby.
- Added Shannon entropy secret verification, placeholder rejection, comment scanning for secrets, and automatic secret masking.
- Added `.gitignore`-aware recursive directory walker with binary detection and file size limits.
- Added inline suppressions (`sinkhound-ignore`, `sinkhound-ignore-next-line`), `.sinkhoundrc.json` config, and baseline support (`--baseline`, `--write-baseline`).
- Added 6 report formats: `pretty`, `json`, `sarif` (2.1.0), `html` (zero-CDN interactive dark dashboard with XSS-safe DOM rendering), `markdown`, and `compact`.
- Added CLI subcommands: `init`, `rules`, and `explain <RULE_ID>`, plus full ESM programmatic API.
