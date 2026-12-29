# Sinkhound Wiki

Welcome to the **Sinkhound** documentation wiki — a zero-runtime-dependency, multi-language Static Application Security Testing (SAST) and secret scanner built on native Node.js (`>=18`).

**Current Release:** `v2.0.1` · **Built-in Rules:** `81` · **Tests:** `113/113` · **Report Formats:** `6` · **Runtime Dependencies:** `0`

## Quick Start

```bash
npx sinkhound .
```

## Wiki Navigation

- **[Installation & Quick Start](Installation-and-Quick-Start)** — Requirements, `npx`, global install, config init, and pre-commit hooks.
- **[CLI Reference](CLI-Reference)** — Commands, flags, filtering, policy gates, and exit codes.
- **[Analysis Engine & Taint Tracking](Analysis-Engine-and-Taint-Tracking)** — JS/TS tokenizer, multi-hop taint propagation, sanitizers, cross-file ESM/CJS graph, and secret detection.
- **[Security Rules & Suppressions](Security-Rules-and-Suppressions)** — All 81 rules, baseline adoption, and inline suppression governance (`--reason`, `--expires`).
- **[CI/CD & Reporting](CI-CD-and-Reporting)** — GitHub Action (`action.yml`), GitHub Code Scanning (SARIF), pre-commit integration, and report formats.

## Project Links

- **GitHub Repository:** https://github.com/chetanngavali/sinkhound
- **npm Package:** https://www.npmjs.com/package/sinkhound
- **Releases & Changelog:** https://github.com/chetanngavali/sinkhound/releases
